package collector

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

type TLSEvent struct {
	Time time.Time `json:"time"`
	Code string    `json:"code"`
}

type TLSStatus struct {
	Disabled         bool       `json:"disabled"`
	UpstreamVerified uint64     `json:"upstream_verified"`
	ClientVerified   uint64     `json:"client_verified"`
	Bypassed         uint64     `json:"bypassed"`
	FakeIPAnswers    int        `json:"fake_ip_answers"`
	LastError        string     `json:"last_error,omitempty"`
	Events           []TLSEvent `json:"events"`
}

type tlsDiagnostics struct {
	mu      sync.Mutex
	status  TLSStatus
	changed chan struct{}
}

func (p *Proxy) TLSStatus() TLSStatus {
	p.tls.mu.Lock()
	defer p.tls.mu.Unlock()
	result := p.tls.status
	result.Events = append([]TLSEvent(nil), result.Events...)
	return result
}

func (d *tlsDiagnostics) disabled() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.status.Disabled
}

func (d *tlsDiagnostics) eventLocked(code string) {
	if n := len(d.status.Events); n > 0 && d.status.Events[n-1].Code == code {
		return
	}
	d.status.Events = append(d.status.Events, TLSEvent{Time: time.Now().UTC(), Code: code})
	if len(d.status.Events) > 16 {
		d.status.Events = append([]TLSEvent(nil), d.status.Events[len(d.status.Events)-16:]...)
	}
}

func (d *tlsDiagnostics) resolution(fakeAnswers int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if fakeAnswers > 0 && d.status.FakeIPAnswers == 0 {
		d.eventLocked("dns:fake_ip_passthrough")
	}
	d.status.FakeIPAnswers = fakeAnswers
}

func (d *tlsDiagnostics) bypassed() {
	d.mu.Lock()
	d.status.Bypassed++
	d.mu.Unlock()
}

func (d *tlsDiagnostics) verified(upstream bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if upstream {
		d.status.UpstreamVerified++
	} else {
		d.status.ClientVerified++
	}
}

func (d *tlsDiagnostics) record(err error) {
	var failure *tlsStageError
	if !errors.As(err, &failure) {
		return
	}
	d.mu.Lock()
	d.status.LastError = failure.Error()
	d.eventLocked(failure.Error())
	d.mu.Unlock()
}

func (d *tlsDiagnostics) disable(err error) {
	d.record(err)
	d.mu.Lock()
	d.status.Disabled = true
	d.eventLocked("tls:passthrough_until_restart")
	wake := d.changed
	d.mu.Unlock()
	if wake != nil {
		select {
		case wake <- struct{}{}:
		default:
		}
	}
}

type tlsStageError struct {
	stage, reason string
	cause         error
}

func (e *tlsStageError) Error() string { return "tls:" + e.stage + ":" + e.reason }
func (e *tlsStageError) Unwrap() error { return e.cause }

func tlsFailure(stage string, err error) error {
	reason := "other"
	var unknown x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	var hostname x509.HostnameError
	var verify *tls.CertificateVerificationError
	var network net.Error
	var record tls.RecordHeaderError
	switch {
	case errors.Is(err, context.Canceled):
		reason = "cancelled"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &network) && network.Timeout():
		reason = "timeout"
	case errors.As(err, &unknown), errors.As(err, &invalid), errors.As(err, &hostname), errors.As(err, &verify):
		reason = "certificate"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, net.ErrClosed):
		reason = "closed"
	case errors.As(err, &record):
		reason = "protocol"
	default:
		// Remote TLS certificate alerts are wrapped in net.OpError. Classify
		// internally; never return or log their raw error text or addresses.
		if text := strings.ToLower(err.Error()); strings.Contains(text, "certificate") || strings.Contains(text, "unknown ca") {
			reason = "certificate"
		} else if errors.As(err, &network) {
			reason = "network"
		}
	}
	return &tlsStageError{stage: stage, reason: reason, cause: err}
}
