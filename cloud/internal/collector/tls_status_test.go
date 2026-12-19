package collector

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestTLSPauseImmediatelyClearsRedirectTargets(t *testing.T) {
	diagnostics := tlsDiagnostics{changed: make(chan struct{}, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	updates := make(chan string, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		maintainRedirect(ctx, time.Hour, func(context.Context) []string {
			if diagnostics.disabled() {
				return nil
			}
			return []string{"203.0.113.2"}
		}, func(_ context.Context, script string) error {
			updates <- script
			return nil
		}, diagnostics.changed)
	}()
	diagnostics.disable(tlsFailure("client_handshake", errors.New("remote error: tls: bad certificate")))
	select {
	case script := <-updates:
		if script != "flush set inet zero_radar tls_targets\n" {
			t.Fatal("paused TLS retained intercept targets")
		}
	case <-time.After(time.Second):
		t.Fatal("TLS pause waited for the periodic DNS refresh")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("redirect refresh failed to stop")
	}
}

func TestTLSStatusSnapshotIsBoundedAndOwned(t *testing.T) {
	p := &Proxy{}
	for i := 0; i < 50; i++ {
		p.tls.resolution(1)
		p.tls.resolution(0)
		p.tls.record(tlsFailure("http_forward", context.DeadlineExceeded))
	}
	p.tls.disable(tlsFailure("client_handshake", errors.New("remote error: tls: bad certificate")))
	p.tls.verified(true)
	p.tls.verified(false)
	p.tls.bypassed()
	status := p.TLSStatus()
	if len(status.Events) != 16 || !status.Disabled || status.UpstreamVerified != 1 || status.ClientVerified != 1 || status.Bypassed != 1 {
		t.Fatal("invalid bounded TLS status")
	}
	status.Events[0].Code = "modified snapshot"
	if p.TLSStatus().Events[0].Code == "modified snapshot" {
		t.Fatal("snapshot aliases internal diagnostics")
	}
}
