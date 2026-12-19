package collector

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const routerTrustTarget = "203.0.113.9:443"

func routerTrustDial(t *testing.T, p *Proxy, origin *httptest.Server) *atomic.Int32 {
	t.Helper()
	dials := new(atomic.Int32)
	p.Dial = func(ctx context.Context, network, target string) (net.Conn, error) {
		dials.Add(1)
		if network != "tcp" || target != routerTrustTarget {
			t.Errorf("original target changed: network=%q target=%q", network, target)
		}
		return (&net.Dialer{}).DialContext(ctx, network, origin.Listener.Addr().String())
	}
	return dials
}

func routerTrustRequest(t *testing.T, p *Proxy, roots *x509.CertPool, wantBody []byte) []byte {
	t.Helper()
	conn, _ := socks(t, p, 1, &net.UDPAddr{IP: net.ParseIP("203.0.113.9"), Port: 443})
	defer conn.Close()
	client := tls.Client(&fragmentedHelloConn{Conn: conn}, &tls.Config{
		ServerName: testCaptureHost, RootCAs: roots, MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
	})
	defer client.Close()
	if err := client.Handshake(); err != nil {
		t.Fatal("client handshake:", err)
	}
	if _, err := io.WriteString(client, "GET /core-game/v1/matches/"+testMatchOne+" HTTP/1.1\r\nHost: "+testCaptureHost+"\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal("HTTP write:", err)
	}
	response, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatal("HTTP read:", err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || !bytes.Equal(body, wantBody) || response.StatusCode != http.StatusOK {
		t.Fatalf("HTTP response changed: status=%d equal=%t err=%v", response.StatusCode, bytes.Equal(body, wantBody), err)
	}
	return append([]byte(nil), client.ConnectionState().PeerCertificates[0].Raw...)
}

func TestRouterTLSUpstreamTrustFailurePreservesOriginCertificate(t *testing.T) {
	var observed atomic.Int32
	p := startProxy(t, func(map[string]any) error { observed.Add(1); return nil })
	body := material(testMatchOne, "127.0.0.1", 33333)
	origin, originRoots, originCertificate := testTLSOrigin(t, testCaptureHost, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(body)
	}))
	// The client trusts the origin; the router deliberately does not. The router
	// must make this determination before sending a substitute certificate.
	p.upstreamRoots = x509.NewCertPool()
	dials := routerTrustDial(t, p, origin)
	for attempt := 1; attempt <= 2; attempt++ {
		certificate := routerTrustRequest(t, p, originRoots, body)
		if !bytes.Equal(certificate, originCertificate) {
			t.Fatalf("attempt %d replaced the original certificate", attempt)
		}
	}
	if got := dials.Load(); got != 3 {
		t.Fatalf("want one rejected preflight plus two direct connections; got %d dials", got)
	}
	if status := p.TLSStatus(); !status.Disabled || status.LastError != "tls:upstream_handshake:certificate" {
		t.Fatalf("upstream trust failure was not reported safely: %+v", status)
	}
	if observed.Load() != 0 || len(p.httpEvents) != 0 {
		t.Fatal("unverified upstream was captured")
	}
	p.Close()
}

func TestRouterTLSClientTrustFailurePassesThroughNextConnection(t *testing.T) {
	var observed atomic.Int32
	p := startProxy(t, func(map[string]any) error { observed.Add(1); return nil })
	body := material(testMatchOne, "127.0.0.1", 33333)
	origin, originRoots, originCertificate := testTLSOrigin(t, testCaptureHost, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(body)
	}))
	p.upstreamRoots = originRoots
	dials := routerTrustDial(t, p, origin)
	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()
	_ = serverConn.SetDeadline(time.Now().Add(5 * time.Second))
	_ = clientConn.SetDeadline(time.Now().Add(5 * time.Second))
	done := make(chan error, 1)
	go func() {
		err := p.tcp(p.ctx, serverConn, routerTrustTarget)
		_ = serverConn.Close()
		done <- err
	}()
	// Only trust the real upstream CA. This forces the first connection to
	// reject the local collector certificate, exactly as an unconfigured game
	// computer would. Awaiting tcp completion removes the retry race.
	client := tls.Client(clientConn, &tls.Config{ServerName: testCaptureHost, RootCAs: originRoots, MinVersion: tls.VersionTLS12})
	if err := client.Handshake(); err == nil {
		client.Close()
		t.Fatal("untrusted local collector CA was accepted")
	}
	_ = client.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("client certificate rejection was not reported")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("client certificate rejection did not terminate capture")
	}
	if status := p.TLSStatus(); !status.Disabled || status.LastError != "tls:client_handshake:certificate" {
		t.Fatalf("client trust failure did not pause TLS capture: %+v", status)
	}
	certificate := routerTrustRequest(t, p, originRoots, body)
	if !bytes.Equal(certificate, originCertificate) {
		t.Fatal("retry did not keep the original certificate")
	}
	if got := dials.Load(); got != 2 {
		t.Fatalf("want first verified preflight and one retry passthrough; got %d dials", got)
	}
	if observed.Load() != 0 || len(p.httpEvents) != 0 {
		t.Fatal("client trust failure or subsequent passthrough was captured")
	}
	p.Close()
}

func TestRouterTLSTrustedCaptureReusesVerifiedConnection(t *testing.T) {
	observed := make(chan map[string]any, 4)
	p := startProxy(t, func(row map[string]any) error { observed <- row; return nil })
	body := material(testMatchOne, "127.0.0.1", 33333)
	origin, originRoots, originCertificate := testTLSOrigin(t, testCaptureHost, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/core-game/v1/matches/"+testMatchOne || r.Host != testCaptureHost {
			t.Error("verified connection changed request semantics")
		}
		_, _ = w.Write(body)
	}))
	p.upstreamRoots = originRoots
	dials := routerTrustDial(t, p, origin)
	clientRoots := x509.NewCertPool()
	if !clientRoots.AppendCertsFromPEM(p.CA.PEM) {
		t.Fatal("invalid collector test CA")
	}
	certificate := routerTrustRequest(t, p, clientRoots, body)
	if bytes.Equal(certificate, originCertificate) {
		t.Fatal("trusted capture unexpectedly passed through")
	}
	select {
	case row := <-observed:
		if row["event"] != "http_response" || row["url"] != "https://"+testCaptureHost+":443/core-game/v1/matches/"+testMatchOne {
			t.Fatal("legal match response was not observed")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("legal match response was not observed")
	}
	if got := dials.Load(); got != 1 {
		t.Fatalf("preflight connection was not reused: %d dials", got)
	}
	if status := p.TLSStatus(); status.Disabled || status.UpstreamVerified != 1 || status.ClientVerified != 1 || status.LastError != "" {
		t.Fatalf("successful capture has incorrect TLS status: %+v", status)
	}
	p.Close()
	if len(observed) != 0 {
		t.Fatal("match response observed more than once")
	}
}

func TestRouterTLSFailureCodesOmitErrorDetails(t *testing.T) {
	const sentinel = "private-test-marker?token=synthetic-secret"
	for _, test := range []struct {
		name, reason string
		err          error
	}{
		{"generic", "other", errors.New(sentinel)},
		{"cancelled", "cancelled", fmt.Errorf("%s: %w", sentinel, context.Canceled)},
		{"timeout", "timeout", fmt.Errorf("%s: %w", sentinel, context.DeadlineExceeded)},
		{"network", "network", &net.OpError{Op: sentinel, Net: "tcp", Err: errors.New(sentinel)}},
		{"certificate", "certificate", fmt.Errorf("%s: %w", sentinel, x509.UnknownAuthorityError{Cert: &x509.Certificate{DNSNames: []string{sentinel}}})},
		{"remote_certificate", "certificate", errors.New("remote error: tls: bad certificate " + sentinel)},
		{"protocol", "protocol", tls.RecordHeaderError{Msg: sentinel}},
		{"closed", "closed", fmt.Errorf("%s: %w", sentinel, io.EOF)},
	} {
		t.Run(test.name, func(t *testing.T) {
			failure := tlsFailure("upstream_handshake", test.err)
			want := "tls:upstream_handshake:" + test.reason
			if failure.Error() != want || !errors.Is(failure, test.err) {
				t.Fatal("failure lost its fixed public code or internal cause")
			}
			p := &Proxy{}
			p.tls.disable(failure)
			status := p.TLSStatus()
			encoded, err := json.Marshal(status)
			if err != nil || !status.Disabled || status.LastError != want || strings.Contains(string(encoded), sentinel) || strings.Contains(string(encoded), "synthetic-secret") {
				t.Fatal("TLS status leaked private upstream error details")
			}
		})
	}
}
