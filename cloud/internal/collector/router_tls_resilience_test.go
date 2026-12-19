package collector

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// All sockets in this file terminate on loopback. The documentation-range
// destination is only the SOCKS metadata passed to the production collector.
const resilienceTarget = "203.0.113.77:443"

func resilienceOrigin(t *testing.T, handle func(net.Conn, int)) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var active sync.Map
	var handlers sync.WaitGroup
	accepted := make(chan struct{})
	go func() {
		defer close(accepted)
		for number := 1; ; number++ {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			active.Store(conn, struct{}{})
			handlers.Add(1)
			go func(number int) {
				defer handlers.Done()
				defer active.Delete(conn)
				defer conn.Close()
				handle(conn, number)
			}(number)
		}
	}()
	t.Cleanup(func() {
		listener.Close()
		<-accepted
		active.Range(func(key, _ any) bool { key.(net.Conn).Close(); return true })
		handlers.Wait()
	})
	return listener
}

func resilienceDial(t *testing.T, p *Proxy, origin net.Listener, calls *atomic.Int32) {
	t.Helper()
	p.Dial = func(ctx context.Context, network, target string) (net.Conn, error) {
		calls.Add(1)
		if network != "tcp" || target != resilienceTarget {
			return nil, errors.New("diagnostic original destination changed")
		}
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp4", origin.Addr().String())
	}
}

func resilienceClient(t *testing.T, p *Proxy) net.Conn {
	t.Helper()
	conn, _ := socks(t, p, 1, &net.UDPAddr{IP: net.ParseIP("203.0.113.77"), Port: 443})
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	t.Cleanup(func() { conn.Close() })
	return conn
}

func resilienceEcho(t *testing.T, p *Proxy, wire []byte) {
	t.Helper()
	conn := resilienceClient(t, p)
	if _, err := conn.Write(wire); err != nil {
		t.Fatal(err)
	}
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	received, err := io.ReadAll(conn)
	if err != nil || !bytes.Equal(received, wire) {
		t.Fatalf("raw stream changed or failed: expected_bytes=%d received_bytes=%d error=%v", len(wire), len(received), err)
	}
	conn.Close()
}

func TestRouterTLSStalledUpstreamFallsBackAndKeepsRetriesRaw(t *testing.T) {
	probeClosed := make(chan struct{})
	origin := resilienceOrigin(t, func(conn net.Conn, number int) {
		if number == 1 {
			// Read the collector's TLS ClientHello but never answer it.
			io.Copy(io.Discard, conn)
			close(probeClosed)
			return
		}
		io.Copy(conn, conn)
	})
	var observations, dials atomic.Int32
	p := startProxy(t, func(map[string]any) error { observations.Add(1); return nil })
	p.tlsHandshakeTimeout = 100 * time.Millisecond
	resilienceDial(t, p, origin, &dials)
	wire := append(syntheticHello(testCaptureHost), []byte("original buffered bytes\x00\xff")...)
	started := time.Now()
	resilienceEcho(t, p, wire)
	if time.Since(started) > 2*time.Second {
		t.Fatal("upstream handshake fallback exceeded its bounded test deadline")
	}
	select {
	case <-probeClosed:
	case <-time.After(time.Second):
		t.Fatal("timed-out upstream handshake connection remained open")
	}
	// A paused session must not repeat certificate interception on retry.
	resilienceEcho(t, p, append(syntheticHello(testCaptureHost), []byte("retry stays raw")...))
	if dials.Load() != 3 || observations.Load() != 0 {
		t.Fatalf("unexpected retry behavior: upstream_dials=%d observations=%d", dials.Load(), observations.Load())
	}
	status := p.TLSStatus()
	if !status.Disabled || status.LastError != "tls:upstream_handshake:timeout" || status.UpstreamVerified != 0 || status.ClientVerified != 0 {
		t.Fatal("stalled upstream did not report a fixed paused-TLS diagnostic")
	}
}

func TestRouterTLSStopCancelsStalledUpstreamHandshake(t *testing.T) {
	probeStarted := make(chan struct{})
	probeClosed := make(chan struct{})
	origin := resilienceOrigin(t, func(conn net.Conn, number int) {
		if number != 1 {
			return
		}
		first := make([]byte, 1)
		if _, err := io.ReadFull(conn, first); err == nil {
			close(probeStarted)
		}
		io.Copy(io.Discard, conn)
		close(probeClosed)
	})
	var observations, dials atomic.Int32
	p := startProxy(t, func(map[string]any) error { observations.Add(1); return nil })
	p.tlsHandshakeTimeout = 10 * time.Second
	resilienceDial(t, p, origin, &dials)
	conn := resilienceClient(t, p)
	if _, err := conn.Write(syntheticHello(testCaptureHost)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-probeStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("collector did not start its upstream handshake")
	}
	stopped := make(chan struct{})
	go func() { p.Close(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("stop did not cancel the upstream TLS handshake")
	}
	select {
	case <-probeClosed:
	case <-time.After(time.Second):
		t.Fatal("stop left the upstream connection open")
	}
	if dials.Load() != 1 || observations.Load() != 0 {
		t.Fatalf("canceled session dialed again or observed data: dials=%d observations=%d", dials.Load(), observations.Load())
	}
}

func TestRouterTLSNonTargetStreamsRemainByteIdentical(t *testing.T) {
	origin := resilienceOrigin(t, func(conn net.Conn, _ int) { io.Copy(conn, conn) })
	var observations, dials atomic.Int32
	p := startProxy(t, func(map[string]any) error { observations.Add(1); return nil })
	p.tlsHandshakeTimeout = 100 * time.Millisecond
	resilienceDial(t, p, origin, &dials)
	for _, wire := range [][]byte{
		append(syntheticHello("unrelated.val.qq.com"), []byte("unrelated TLS tail\x00\xff")...),
		[]byte("opaque non-TLS stream\x00\xff"),
	} {
		resilienceEcho(t, p, wire)
	}
	if dials.Load() != 2 || observations.Load() != 0 {
		t.Fatalf("non-target stream triggered a TLS probe or capture: dials=%d observations=%d", dials.Load(), observations.Load())
	}
	status := p.TLSStatus()
	if status.Disabled || status.LastError != "" || status.UpstreamVerified != 0 || status.ClientVerified != 0 {
		t.Fatal("non-target stream changed capture TLS verification state")
	}
}
