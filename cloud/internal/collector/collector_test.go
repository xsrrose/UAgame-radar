package collector

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testMatchOne = "11111111-1111-4111-8111-111111111111"
const testMatchTwo = "22222222-2222-4222-8222-222222222222"
const testCaptureHost = "alpha1-glz-redge.val.qq.com"

func material(id, host string, port int) []byte {
	b, _ := json.Marshal(map[string]any{"MatchID": id, "State": "IN_PROGRESS", "Authorization": "secret", "Players": []any{map[string]any{"Subject": "p1", "TeamID": "Blue", "Token": "secret"}}, "ConnectionDetails": map[string]any{"PlayerKey": base64.StdEncoding.EncodeToString(make([]byte, 64)), "GameServerFallbackHost": host, "GameServerPort": port, "TeamMatchToken": "secret"}})
	return b
}
func TestObserverFilteringAndBootstrap(t *testing.T) {
	rows := []map[string]any{}
	o := &Observer{Sink: func(v map[string]any) error { rows = append(rows, v); return nil }}
	remote := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 33333}
	local := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 22222}
	o.UDP([]byte("before"), remote, local, false)
	o.UDP([]byte("unrelated"), &net.UDPAddr{IP: net.ParseIP("127.0.0.2"), Port: 33333}, local, false)
	if len(rows) != 0 {
		t.Fatal("UDP uploaded before match known")
	}
	o.HTTP(context.Background(), "GET", "https://"+testCaptureHost+"/core-game/v1/matches/"+testMatchOne, material(testMatchOne, "127.0.0.1", 33333))
	if len(rows) != 2 || rows[0]["event"] != "http_response" || rows[1]["event"] != "udp_packet" {
		t.Fatalf("bootstrap/order: %d", len(rows))
	}
	b, _ := json.Marshal(rows)
	if bytes.Contains(b, []byte("secret")) {
		t.Fatal("credentials were not stripped")
	}
	o.UDP([]byte("ok"), remote, local, true)
	if len(rows) != 3 {
		t.Fatal("matched incoming dropped")
	}
	o.HTTP(context.Background(), "GET", "https://"+testCaptureHost+"/core-game/v1/matches/"+testMatchOne, []byte(`{"MatchID":"`+testMatchOne+`","State":"ENDED"}`))
	n := len(rows)
	o.UDP([]byte("late"), remote, local, true)
	if len(rows) != n {
		t.Fatal("ended match uploaded")
	}
	for i := 0; i < 400; i++ {
		o.UDP(make([]byte, 65500), remote, local, false)
	}
	if len(o.pending) > 512 || o.pendingBytes > 4<<20 {
		t.Fatal("pending queue unbounded")
	}
	o.HTTP(context.Background(), "GET", "https://"+testCaptureHost+"/core-game/v1/matches/"+testMatchTwo, material(testMatchTwo, "127.0.0.2", 44444))
	if len(rows) != n+1 {
		t.Fatal("previous match packets crossed generation")
	}
}

func TestObserverMatchHintRejectsLatePreviousMatch(t *testing.T) {
	var rows []map[string]any
	o := &Observer{Sink: func(v map[string]any) error { rows = append(rows, v); return nil }}
	oldURL := "https://" + testCaptureHost + "/core-game/v1/matches/" + testMatchOne
	newURL := "https://" + testCaptureHost + "/core-game/v1/matches/" + testMatchTwo
	playersURL := "https://" + testCaptureHost + "/core-game/v1/players/33333333-3333-4333-8333-333333333333"
	o.HTTP(context.Background(), "GET", oldURL, material(testMatchOne, "127.0.0.1", 33333))
	if o.Match != testMatchOne {
		t.Fatal("initial match material not accepted")
	}
	o.HTTP(context.Background(), "GET", playersURL, []byte(`{"MatchID":"`+testMatchTwo+`","Private":"must not upload"}`))
	if o.MatchHint != testMatchTwo || o.Match != "" || len(o.targets) != 0 {
		t.Fatal("new in-game match did not clear stale UDP targets")
	}
	if got := rows[len(rows)-1]; got["url"] != "https://"+testCaptureHost+"/core-game/v1/players" {
		t.Fatal("player identifier leaked into the emitted URL")
	}
	body := rows[len(rows)-1]["response"].(map[string]any)["body_json"].(map[string]any)
	if len(body) != 1 || body["MatchID"] != testMatchTwo {
		t.Fatal("player match hint was not minimized")
	}
	before := len(rows)
	o.HTTP(context.Background(), "GET", oldURL, material(testMatchOne, "127.0.0.1", 33333))
	if len(rows) != before {
		t.Fatal("late previous-match response was emitted")
	}
	o.HTTP(context.Background(), "GET", newURL, material(testMatchTwo, "127.0.0.2", 44444))
	if o.Match != testMatchTwo || len(o.targets) != 1 {
		t.Fatal("current match material was not accepted")
	}
}

func TestObserverDNSDoesNotBlockAndStaleResolutionCannotRestoreOldMatch(t *testing.T) {
	rows := []map[string]any{}
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	o := &Observer{
		Sink: func(v map[string]any) error { rows = append(rows, v); return nil },
		resolveTargetsFn: func(context.Context, []string, int) map[string]bool {
			started <- struct{}{}
			<-release
			return map[string]bool{"192.0.2.10:33333": true}
		},
	}
	old := material(testMatchOne, "match-server.example", 33333)
	done := make(chan struct{})
	go func() {
		o.HTTP(context.Background(), "GET", "https://"+testCaptureHost+"/core-game/v1/matches/"+testMatchOne, old)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(250 * time.Millisecond):
		t.Fatal("match HTTP handling waited for DNS resolution")
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("background DNS resolution did not start")
	}
	playersURL := "https://" + testCaptureHost + "/core-game/v1/players/33333333-3333-4333-8333-333333333333"
	o.HTTP(context.Background(), "GET", playersURL, []byte(`{"MatchID":"`+testMatchTwo+`"}`))
	close(release)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		o.mu.RLock()
		stale := o.Match == testMatchOne || len(o.targets) != 0
		o.mu.RUnlock()
		if !stale {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("late DNS result restored the previous match targets")
}
func startProxy(t *testing.T, sink func(map[string]any) error) *Proxy {
	t.Helper()
	ca, e := LoadCA(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	p := &Proxy{Address: "127.0.0.1:0", Password: "unit-test-password", CA: ca, Observer: &Observer{Sink: sink}}
	if e = p.Start(context.Background()); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(p.Close)
	return p
}
func socks(t *testing.T, p *Proxy, command byte, target *net.UDPAddr) (net.Conn, string) {
	t.Helper()
	c, e := net.Dial("tcp", p.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write([]byte{5, 1, 2})
	buf := make([]byte, 2)
	io.ReadFull(c, buf)
	if !bytes.Equal(buf, []byte{5, 2}) {
		t.Fatal("method")
	}
	auth := append([]byte{1, 2, 'v', 'r', byte(len(p.Password))}, []byte(p.Password)...)
	c.Write(auth)
	io.ReadFull(c, buf)
	if buf[1] != 0 {
		t.Fatal("auth")
	}
	c.Write(append([]byte{5, command, 0}, address(target)...))
	h := make([]byte, 3)
	if _, e = io.ReadFull(c, h); e != nil || h[1] != 0 {
		t.Fatal("command", e)
	}
	bound, e := readAddr(c)
	if e != nil {
		t.Fatal(e)
	}
	return c, bound
}
func TestSOCKSUDPAndTCP(t *testing.T) {
	p := startProxy(t, func(map[string]any) error { return nil })
	noauth, _ := net.Dial("tcp", p.Addr().String())
	noauth.SetDeadline(time.Now().Add(time.Second))
	noauth.Write([]byte{5, 1, 0})
	b := make([]byte, 2)
	io.ReadFull(noauth, b)
	noauth.Close()
	if b[1] != 255 {
		t.Fatal("unauthenticated proxy accepted")
	}
	echo, e := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if e != nil {
		t.Fatal(e)
	}
	defer echo.Close()
	go func() {
		b := make([]byte, 2048)
		for {
			n, a, e := echo.ReadFromUDP(b)
			if e != nil {
				return
			}
			echo.WriteToUDP(b[:n], a)
		}
	}()
	tcp, bound := socks(t, p, 3, &net.UDPAddr{IP: net.IPv4zero})
	defer tcp.Close()
	remote, _ := net.ResolveUDPAddr("udp", bound)
	u, _ := net.DialUDP("udp", nil, remote)
	defer u.Close()
	u.SetDeadline(time.Now().Add(3 * time.Second))
	packet := append(append([]byte{0, 0, 0}, address(echo.LocalAddr().(*net.UDPAddr))...), []byte("udp-echo")...)
	u.Write(packet)
	buf := make([]byte, 2048)
	n, e := u.Read(buf)
	if e != nil || !bytes.Equal(buf[:n], packet) {
		t.Fatal("UDP forwarding", e)
	}
	listener, _ := net.Listen("tcp", "127.0.0.1:0")
	defer listener.Close()
	go func() {
		c, e := listener.Accept()
		if e == nil {
			defer c.Close()
			io.Copy(c, c)
		}
	}()
	a := listener.Addr().(*net.TCPAddr)
	c, _ := socks(t, p, 1, &net.UDPAddr{IP: a.IP, Port: a.Port})
	defer c.Close()
	c.Write([]byte("tcp-echo"))
	got := make([]byte, 8)
	_, e = io.ReadFull(c, got)
	if e != nil || string(got) != "tcp-echo" {
		t.Fatal("TCP forwarding", e)
	}
}
func TestTLSRoundTripAndSanitization(t *testing.T) {
	observed := make(chan map[string]any, 4)
	p := startProxy(t, func(v map[string]any) error { observed <- v; return nil })
	upstreamCA, e := LoadCA(filepath.Join(t.TempDir(), "upstream"))
	if e != nil {
		t.Fatal(e)
	}
	cert, _ := upstreamCA.leaf(testCaptureHost)
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer local-only" {
			t.Error("upstream authorization changed")
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(material(testMatchOne, "127.0.0.1", 33333))
	}))
	origin.TLS = &tls.Config{Certificates: []tls.Certificate{*cert}}
	origin.StartTLS()
	defer origin.Close()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(upstreamCA.PEM)
	p.upstreamRoots = pool
	p.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, origin.Listener.Addr().String())
	}
	c, _ := socks(t, p, 1, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 443})
	defer c.Close()
	trusted := x509.NewCertPool()
	trusted.AppendCertsFromPEM(p.CA.PEM)
	client := tls.Client(c, &tls.Config{ServerName: testCaptureHost, RootCAs: trusted})
	if e = client.Handshake(); e != nil {
		t.Fatal(e)
	}
	io.WriteString(client, "GET /core-game/v1/matches/"+testMatchOne+" HTTP/1.1\r\nHost: "+testCaptureHost+"\r\nAuthorization: Bearer local-only\r\nConnection: close\r\n\r\n")
	res, e := http.ReadResponse(bufio.NewReader(client), nil)
	if e != nil {
		t.Fatal(e)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if !bytes.Equal(body, material(testMatchOne, "127.0.0.1", 33333)) {
		t.Fatal("response changed")
	}
	for i := 0; i < 1; i++ {
		select {
		case v := <-observed:
			b, _ := json.Marshal(v)
			if strings.Contains(string(b), "local-only") || strings.Contains(string(b), "secret") {
				t.Fatal("secret leaked")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("HTTP not observed")
		}
	}
}
func TestUplinkByteLimit(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	u := &Uplink{events: make(chan json.RawMessage, 4096), done: make(chan struct{}), cancel: cancel}
	for i := 0; i < 200; i++ {
		_ = u.Feed(map[string]any{"event": "udp_packet", "payload_base64": strings.Repeat("a", 88000)})
	}
	if u.queuedBytes.Load() > 8<<20 || u.Dropped.Load() == 0 {
		t.Fatal("byte limit failed")
	}
	_ = u.Feed(map[string]any{"event": "http_response", "padding": strings.Repeat("a", 256<<10)})
	if ctx.Err() == nil {
		t.Fatal("critical overflow did not stop capture")
	}
}
func TestFailedLoginDoesNotListen(t *testing.T) {
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "denied", 401) }))
	defer remote.Close()
	c := NewControl(Options{Server: remote.URL, DevHTTP: true, Socks: "127.0.0.1:0", CAPath: t.TempDir()})
	defer c.Close()
	r := httptest.NewRequest("POST", "/api/login", strings.NewReader(`{"card":"invalid-card"}`))
	r.Header.Set("Authorization", "Bearer "+c.Admin)
	w := httptest.NewRecorder()
	c.Handler().ServeHTTP(w, r)
	if w.Code != 401 || c.proxy != nil || c.up != nil {
		t.Fatal("capture started without card")
	}
}
