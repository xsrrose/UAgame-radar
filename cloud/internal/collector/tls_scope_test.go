package collector

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCaptureHTTPScope(t *testing.T) {
	base := "https://" + testCaptureHost + "/core-game/v1/matches/" + testMatchOne
	for _, test := range []struct {
		method, raw string
		allowed     bool
	}{
		{"GET", base, true}, {"GET", base + "?private=not-uploaded", true},
		{"POST", base, false}, {"GET", base + "/loadouts", false},
		{"GET", base + "/", false}, {"GET", strings.Replace(base, "/matches/", "/players/", 1), true},
		{"GET", strings.Replace(base, testMatchOne, "invalid", 1), false},
		{"GET", strings.Replace(base, "https:", "http:", 1), false},
		{"GET", strings.Replace(base, testCaptureHost, "alpha2-glz-redge.val.qq.com", 1), false},
		{"GET", strings.Replace(base, testCaptureHost, testCaptureHost+".evil.example", 1), false},
		{"GET", strings.Replace(base, testCaptureHost, "glz-na-1.na.a.pvp.net", 1), false},
		{"GET", strings.Replace(base, testCaptureHost, "user@"+testCaptureHost, 1), false},
		{"GET", strings.Replace(base, testCaptureHost, testCaptureHost+":444", 1), false},
		{"GET", strings.Replace(base, "matches", "%6datches", 1), false},
	} {
		u, err := url.Parse(test.raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := captureResource(test.method, u) != ""; got != test.allowed {
			t.Errorf("scope %s %s: got %v", test.method, test.raw, got)
		}
	}
	var rows []map[string]any
	o := &Observer{Sink: func(row map[string]any) error { rows = append(rows, row); return nil }}
	o.HTTP(context.Background(), "GET", base+"?private=never-upload", material(testMatchOne, "127.0.0.1", 12345))
	if len(rows) != 1 || rows[0]["event"] != "http_response" || rows[0]["url"] != base {
		t.Fatal("only sanitized match response should be emitted")
	}
	o.HTTP(context.Background(), "POST", base, material(testMatchOne, "127.0.0.1", 12345))
	o.HTTP(context.Background(), "GET", base+"/loadouts", material(testMatchOne, "127.0.0.1", 12345))
	o.HTTP(context.Background(), "GET", base, material(testMatchTwo, "127.0.0.1", 12345))
	if len(rows) != 1 {
		t.Fatal("unrelated or mismatched response observed")
	}
}

func testTLSOrigin(t *testing.T, host string, handler http.Handler) (*httptest.Server, *x509.CertPool, []byte) {
	t.Helper()
	ca, err := LoadCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cert, err := ca.leaf(host)
	if err != nil {
		t.Fatal(err)
	}
	origin := httptest.NewUnstartedServer(handler)
	origin.TLS = &tls.Config{Certificates: []tls.Certificate{*cert}}
	origin.StartTLS()
	t.Cleanup(origin.Close)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca.PEM)
	return origin, pool, cert.Certificate[0]
}

func proxyOrigin(p *Proxy, origin *httptest.Server) {
	p.Dial = func(ctx context.Context, network, target string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, origin.Listener.Addr().String())
	}
}

func TestNonCaptureTLSKeepsOriginalCertificate(t *testing.T) {
	for _, host := range []string{"unrelated.val.qq.com", "glz-na-1.na.a.pvp.net", testCaptureHost + ".evil.example"} {
		t.Run(host, func(t *testing.T) {
			var observations atomic.Int32
			p := startProxy(t, func(map[string]any) error { observations.Add(1); return nil })
			origin, roots, certificate := testTLSOrigin(t, host, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Write([]byte("application response unchanged"))
			}))
			proxyOrigin(p, origin)
			conn, _ := socks(t, p, 1, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 443})
			defer conn.Close()
			client := tls.Client(&fragmentedHelloConn{Conn: conn}, &tls.Config{ServerName: host, RootCAs: roots})
			if err := client.Handshake(); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(client.ConnectionState().PeerCertificates[0].Raw, certificate) {
				t.Fatal("non-target certificate replaced")
			}
			io.WriteString(client, "GET / HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n")
			response, err := http.ReadResponse(bufio.NewReader(client), nil)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(response.Body)
			response.Body.Close()
			if err != nil || string(body) != "application response unchanged" {
				t.Fatal("application payload changed", err)
			}
			client.Close()
			p.Close()
			if observations.Load() != 0 {
				t.Fatal("non-target TLS was observed")
			}
		})
	}
}

type fragmentedHelloConn struct {
	net.Conn
	once sync.Once
}

func (c *fragmentedHelloConn) Write(data []byte) (int, error) {
	transformed := data
	c.once.Do(func() {
		if len(data) < 10 || data[0] != 22 {
			return
		}
		size := int(binary.BigEndian.Uint16(data[3:]))
		if size+5 > len(data) || size < 4 {
			return
		}
		transformed = nil
		for _, fragment := range [][]byte{data[5:7], data[7 : 5+size]} {
			transformed = append(transformed, data[:3]...)
			transformed = binary.BigEndian.AppendUint16(transformed, uint16(len(fragment)))
			transformed = append(transformed, fragment...)
		}
		transformed = append(transformed, data[5+size:]...)
	})
	_, err := c.Conn.Write(transformed)
	if err != nil {
		return 0, err
	}
	return len(data), nil
}

func TestTargetTLSOnlyCopiesMatchResponses(t *testing.T) {
	observed := make(chan map[string]any, 8)
	p := startProxy(t, func(row map[string]any) error { observed <- row; return nil })
	matchPath := "/core-game/v1/matches/" + testMatchOne
	origin, roots, _ := testTLSOrigin(t, testCaptureHost, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != testCaptureHost || r.Header.Get("Authorization") != "Bearer local-only" {
			t.Error("request semantics changed")
		}
		if r.URL.Path == matchPath && r.Method == "GET" {
			if r.Header.Get("Accept-Encoding") != "identity" {
				t.Error("match encoding not requested")
			}
			w.Write(material(testMatchOne, "127.0.0.1", 33333))
		} else {
			if r.Header.Get("Accept-Encoding") != "gzip" {
				t.Error("unrelated encoding header changed")
			}
			w.Header().Set("Content-Encoding", "gzip")
			w.Write([]byte("opaque bytes: do not parse"))
		}
	}))
	p.upstreamRoots = roots
	proxyOrigin(p, origin)
	conn, _ := socks(t, p, 1, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 443})
	defer conn.Close()
	trusted := x509.NewCertPool()
	trusted.AppendCertsFromPEM(p.CA.PEM)
	client := tls.Client(&fragmentedHelloConn{Conn: conn}, &tls.Config{ServerName: testCaptureHost, RootCAs: trusted})
	if err := client.Handshake(); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(client)
	for _, request := range []struct{ method, path string }{{"GET", "/unrelated"}, {"GET", matchPath + "?private=local"}, {"POST", matchPath}, {"GET", matchPath + "/teamchatmuctoken"}} {
		io.WriteString(client, request.method+" "+request.path+" HTTP/1.1\r\nHost: "+testCaptureHost+"\r\nAuthorization: Bearer local-only\r\nAccept-Encoding: gzip\r\nContent-Length: 0\r\n\r\n")
		response, err := http.ReadResponse(reader, nil)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if request.method == "GET" && strings.HasPrefix(request.path, matchPath+"?") {
			if !bytes.Equal(body, material(testMatchOne, "127.0.0.1", 33333)) {
				t.Fatal("match response changed")
			}
		} else if string(body) != "opaque bytes: do not parse" || response.Header.Get("Content-Encoding") != "gzip" {
			t.Fatal("unrelated response changed")
		}
	}
	select {
	case row := <-observed:
		encoded, _ := json.Marshal(row)
		if strings.Contains(string(encoded), "private") || strings.Contains(string(encoded), "local-only") || strings.Contains(string(encoded), "secret") {
			t.Fatal("unnecessary data uploaded")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("match response not captured")
	}
	client.Close()
	p.Close()
	if len(observed) != 0 {
		t.Fatal("unrelated response captured")
	}
}

func TestUntrustedTargetCertificateStillRejectedByClient(t *testing.T) {
	var seen atomic.Int32
	p := startProxy(t, func(map[string]any) error { seen.Add(1); return nil })
	origin, _, _ := testTLSOrigin(t, testCaptureHost, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("untrusted upstream received HTTP") }))
	proxyOrigin(p, origin)
	conn, _ := socks(t, p, 1, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 443})
	defer conn.Close()
	trusted := x509.NewCertPool()
	trusted.AppendCertsFromPEM(p.CA.PEM)
	client := tls.Client(conn, &tls.Config{ServerName: testCaptureHost, RootCAs: trusted})
	// The router cannot trust the upstream, so it must preserve the original
	// connection. The client only trusts the collector CA and must still reject
	// the actual upstream certificate; fallback cannot disable verification.
	if err := client.Handshake(); err == nil {
		t.Fatal("client accepted an untrusted upstream certificate after fallback")
	}
	if status := p.TLSStatus(); !status.Disabled || status.LastError != "tls:upstream_handshake:certificate" {
		t.Fatalf("upstream trust failure did not pause interception: %+v", status)
	}
	client.Close()
	p.Close()
	if seen.Load() != 0 {
		t.Fatal("unverified upstream captured")
	}
}

func TestUnrelatedTargetHTTPUpgradeRemainsDuplex(t *testing.T) {
	var observations atomic.Int32
	p := startProxy(t, func(map[string]any) error { observations.Add(1); return nil })
	origin, roots, _ := testTLSOrigin(t, testCaptureHost, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, buffered, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		buffered.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: test-echo\r\n\r\n")
		buffered.Flush()
		io.Copy(conn, buffered)
	}))
	p.upstreamRoots = roots
	proxyOrigin(p, origin)
	conn, _ := socks(t, p, 1, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 443})
	defer conn.Close()
	trusted := x509.NewCertPool()
	trusted.AppendCertsFromPEM(p.CA.PEM)
	client := tls.Client(conn, &tls.Config{ServerName: testCaptureHost, RootCAs: trusted})
	if err := client.Handshake(); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(client)
	request := "GET /unrelated-upgrade HTTP/1.1\r\nHost: " + testCaptureHost + "\r\nConnection: Upgrade\r\nUpgrade: test-echo\r\n\r\n"
	payload := []byte{0, 0xff, 5, 19, 0, 0x7f}
	client.Write(append([]byte(request), payload...))
	response, err := http.ReadResponse(reader, nil)
	if err != nil || response.StatusCode != http.StatusSwitchingProtocols {
		t.Fatal("upgrade rejected", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(reader, got); err != nil || !bytes.Equal(got, payload) {
		t.Fatal("buffered upgrade bytes lost", err)
	}
	client.Write(payload)
	if _, err := io.ReadFull(reader, got); err != nil || !bytes.Equal(got, payload) {
		t.Fatal("upgrade stream not duplex", err)
	}
	client.Close()
	p.Close()
	if observations.Load() != 0 {
		t.Fatal("unrelated upgraded data observed")
	}
}

func TestUnrelatedTargetHTTPInformationalResponses(t *testing.T) {
	var observations atomic.Int32
	p := startProxy(t, func(map[string]any) error { observations.Add(1); return nil })
	payload := "send only after 100 Continue"
	origin, roots, _ := testTLSOrigin(t, testCaptureHost, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/unrelated" || r.Header.Get("Expect") != "100-continue" {
			t.Error("request semantics changed")
		}
		w.Header().Set("X-Early-Hint", "preserved")
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Del("X-Early-Hint")
		w.WriteHeader(http.StatusContinue)
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != payload {
			t.Error("request body changed", err)
		}
		w.Write(body)
	}))
	p.upstreamRoots = roots
	proxyOrigin(p, origin)
	conn, _ := socks(t, p, 1, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 443})
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	trusted := x509.NewCertPool()
	trusted.AppendCertsFromPEM(p.CA.PEM)
	client := tls.Client(conn, &tls.Config{ServerName: testCaptureHost, RootCAs: trusted})
	if err := client.Handshake(); err != nil {
		t.Fatal(err)
	}
	request, _ := http.NewRequest("POST", "https://"+testCaptureHost+"/unrelated", nil)
	request.Header.Set("Expect", "100-continue")
	request.ContentLength = int64(len(payload))
	// Send headers alone: a client is permitted to wait for 100 before its body.
	io.WriteString(client, "POST /unrelated HTTP/1.1\r\nHost: "+testCaptureHost+"\r\nExpect: 100-continue\r\nContent-Length: "+strconv.Itoa(len(payload))+"\r\n\r\n")
	reader := bufio.NewReader(client)
	for _, code := range []int{http.StatusEarlyHints, http.StatusContinue} {
		response, err := http.ReadResponse(reader, request)
		if err != nil || response.StatusCode != code {
			t.Fatalf("informational response %d missing: %v", code, err)
		}
		if code == http.StatusEarlyHints && response.Header.Get("X-Early-Hint") != "preserved" {
			t.Fatal("early hints header changed")
		}
		response.Body.Close()
	}
	io.WriteString(client, payload)
	response, err := http.ReadResponse(reader, request)
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatal("final response missing", err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || string(body) != payload {
		t.Fatal("response body changed", err)
	}
	client.Close()
	p.Close()
	if observations.Load() != 0 {
		t.Fatal("unrelated request observed")
	}
}

func TestUnrelatedTargetHTTPRejectsBeforeRequestBody(t *testing.T) {
	var observations atomic.Int32
	p := startProxy(t, func(map[string]any) error { observations.Add(1); return nil })
	origin, roots, _ := testTLSOrigin(t, testCaptureHost, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		io.WriteString(w, "request rejected before body")
	}))
	p.upstreamRoots = roots
	proxyOrigin(p, origin)
	conn, _ := socks(t, p, 1, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 443})
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	trusted := x509.NewCertPool()
	trusted.AppendCertsFromPEM(p.CA.PEM)
	client := tls.Client(conn, &tls.Config{ServerName: testCaptureHost, RootCAs: trusted})
	if err := client.Handshake(); err != nil {
		t.Fatal(err)
	}
	io.WriteString(client, "POST /unrelated HTTP/1.1\r\nHost: "+testCaptureHost+"\r\nExpect: 100-continue\r\nContent-Length: 64\r\n\r\n")
	response, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil || response.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatal("early rejection missing", err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || string(body) != "request rejected before body" {
		t.Fatal("early rejection response changed", err)
	}
	client.Close()
	p.Close()
	if observations.Load() != 0 {
		t.Fatal("unrelated rejected request observed")
	}
}

func syntheticExtension(kind uint16, value []byte) []byte {
	extension := binary.BigEndian.AppendUint16(nil, kind)
	extension = binary.BigEndian.AppendUint16(extension, uint16(len(value)))
	return append(extension, value...)
}

func syntheticHello(host string, extraExtensions ...[]byte) []byte {
	body := append([]byte{3, 3}, make([]byte, 32)...)
	body = append(body, 0, 0, 2, 0x13, 1, 1, 0)
	var extensions []byte
	if host != "" {
		name := binary.BigEndian.AppendUint16(nil, uint16(len(host)+3))
		name = append(name, 0)
		name = binary.BigEndian.AppendUint16(name, uint16(len(host)))
		name = append(name, host...)
		extensions = append(extensions, 0, 0)
		extensions = binary.BigEndian.AppendUint16(extensions, uint16(len(name)))
		extensions = append(extensions, name...)
	}
	for _, extension := range extraExtensions {
		extensions = append(extensions, extension...)
	}
	body = binary.BigEndian.AppendUint16(body, uint16(len(extensions)))
	body = append(body, extensions...)
	hello := []byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	hello = append(hello, body...)
	record := binary.BigEndian.AppendUint16([]byte{22, 3, 3}, uint16(len(hello)))
	return append(record, hello...)
}

func bypassHelloFixtures() []struct {
	name string
	data []byte
} {
	return []struct {
		name string
		data []byte
	}{
		{"h2-only", syntheticHello(testCaptureHost, syntheticExtension(16, []byte{0, 3, 2, 'h', '2'}))},
		{"empty-alpn", syntheticHello(testCaptureHost, syntheticExtension(16, []byte{0, 0}))},
		{"ech", syntheticHello(testCaptureHost, syntheticExtension(0xfe0d, []byte{0}))},
		{"duplicate-sni", syntheticHello(testCaptureHost, syntheticExtension(0, nil))},
		{"duplicate-extension", syntheticHello(testCaptureHost, syntheticExtension(1234, nil), syntheticExtension(1234, nil))},
		{"malformed-sni", syntheticHello("", syntheticExtension(0, []byte{0, 4, 0, 0, 1, 'x', 'y'}))},
	}
}

func TestUnsupportedClientHelloNeverConsumesBytes(t *testing.T) {
	for _, fixture := range bypassHelloFixtures() {
		t.Run(fixture.name, func(t *testing.T) {
			reader := bufio.NewReaderSize(bytes.NewReader(fixture.data), 65536)
			if serverName(reader) != "" {
				t.Fatal("unsupported hello selected for decryption")
			}
			remaining, err := io.ReadAll(reader)
			if err != nil || !bytes.Equal(remaining, fixture.data) {
				t.Fatal("inspection consumed data", err)
			}
		})
	}
	for _, protocols := range [][]byte{{0, 9, 8, 'h', 't', 't', 'p', '/', '1', '.', '1'}, {0, 12, 2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1'}} {
		data := syntheticHello(testCaptureHost, syntheticExtension(16, protocols))
		if serverName(bufio.NewReaderSize(bytes.NewReader(data), 65536)) != testCaptureHost {
			t.Fatal("supported HTTP/1.1 offer missed")
		}
	}
}

func TestClientHelloInspectionNeverConsumesBytes(t *testing.T) {
	valid := syntheticHello(testCaptureHost)
	for _, data := range [][]byte{valid, syntheticHello(""), []byte("plain tcp bytes"), valid[:12], append([]byte{22, 3, 3, 0xff, 0xff}, []byte("oversize")...)} {
		reader := bufio.NewReaderSize(bytes.NewReader(data), 65536)
		name := serverName(reader)
		if bytes.Equal(data, valid) && name != testCaptureHost {
			t.Fatal("valid name missed")
		}
		if !bytes.Equal(data, valid) && name != "" {
			t.Fatal("malformed hello matched")
		}
		remaining, err := io.ReadAll(reader)
		if err != nil || !bytes.Equal(remaining, data) {
			t.Fatal("inspection consumed data")
		}
	}
}

func TestUnknownTLSBytesPassThrough(t *testing.T) {
	fixtures := [][]byte{syntheticHello(""), []byte("not TLS, original payload"), append([]byte{22, 3, 3, 0, 3}, []byte{1, 2, 3}...)}
	for _, fixture := range bypassHelloFixtures() {
		fixtures = append(fixtures, fixture.data)
	}
	for _, data := range fixtures {
		p := startProxy(t, func(map[string]any) error { t.Error("unrelated bytes observed"); return nil })
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			c, err := listener.Accept()
			if err == nil {
				defer c.Close()
				io.Copy(c, c)
			}
		}()
		p.Dial = func(ctx context.Context, network, target string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, listener.Addr().String())
		}
		conn, _ := socks(t, p, 1, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 443})
		conn.Write(data)
		if tcp, ok := conn.(*net.TCPConn); ok {
			if err := tcp.CloseWrite(); err != nil {
				t.Fatal(err)
			}
		}
		got := make([]byte, len(data))
		_, err = io.ReadFull(conn, got)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatal("passthrough lost original bytes", err)
		}
		conn.Close()
		p.Close()
		listener.Close()
	}
}
