package collector

import (
	"context"
	"errors"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"
)

type scopedResolver struct {
	hosts   []string
	failed  bool
	answers []net.IPAddr
}

func (r *scopedResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	r.hosts = append(r.hosts, host)
	if r.failed {
		return nil, errors.New("DNS unavailable")
	}
	if r.answers != nil {
		return r.answers, nil
	}
	return []net.IPAddr{{IP: net.ParseIP("203.0.113.2")}, {IP: net.ParseIP("203.0.113.1")}, {IP: net.ParseIP("203.0.113.2")}, {IP: net.ParseIP("2001:db8::1")}}, nil
}

func TestRedirectResolvesOnlyRecordedHost(t *testing.T) {
	resolver := &scopedResolver{}
	ips := resolveCaptureIPv4(context.Background(), resolver)
	if !reflect.DeepEqual(resolver.hosts, []string{testCaptureHost}) || !reflect.DeepEqual(ips, []string{"203.0.113.1", "203.0.113.2"}) {
		t.Fatal("resolution expanded or malformed", resolver.hosts, ips)
	}
	resolver.failed = true
	if len(resolveCaptureIPv4(context.Background(), resolver)) != 0 {
		t.Fatal("DNS failure retained old targets")
	}
}

func TestRedirectExcludesRecognizedFakeIPRange(t *testing.T) {
	for _, sample := range []struct {
		address string
		allowed bool
	}{
		{"198.17.255.255", true}, {"198.18.0.0", false},
		{"198.18.0.42", false}, {"198.19.255.255", false},
		{"198.20.0.0", true}, {"203.0.113.1", true},
		{"::ffff:198.18.0.42", false},
	} {
		t.Run(sample.address, func(t *testing.T) {
			ips := resolveCaptureIPv4(context.Background(), diagnosticDNS{sample.address})
			if (len(ips) != 0) != sample.allowed {
				t.Fatalf("unexpected redirect eligibility for %s: %v", sample.address, ips)
			}
		})
	}
}

func TestRedirectScriptsDoNotInstallFakeIPTargets(t *testing.T) {
	mixed := []string{"203.0.113.1", "198.18.0.42", "198.19.255.255"}
	setup, err := redirectSetupScript("192.0.2.2", "17891", mixed)
	if err != nil || !strings.Contains(setup, "add element inet zero_radar tls_targets { 203.0.113.1 }") || strings.Contains(setup, "198.18.") || strings.Contains(setup, "198.19.") {
		t.Fatal("mixed setup did not retain only original destinations", err, setup)
	}
	refresh, err := redirectRefreshScript(mixed)
	if err != nil || refresh != "flush set inet zero_radar tls_targets\nadd element inet zero_radar tls_targets { 203.0.113.1 }\n" {
		t.Fatal("mixed refresh did not filter fake addresses", err, refresh)
	}
	refresh, err = redirectRefreshScript([]string{"198.18.0.42", "198.19.255.255"})
	if err != nil || refresh != "flush set inet zero_radar tls_targets\n" {
		t.Fatal("fake-only refresh must atomically empty the set", err, refresh)
	}
}

func TestRedirectResolutionReportsFakeIPWithoutExpandingScope(t *testing.T) {
	resolver := &scopedResolver{answers: []net.IPAddr{
		{IP: net.ParseIP("203.0.113.2")}, {IP: net.ParseIP("198.18.0.42")},
		{IP: net.ParseIP("198.19.0.1")}, {IP: net.ParseIP("::ffff:198.18.0.42")},
		{IP: net.ParseIP("203.0.113.1")}, {IP: net.ParseIP("203.0.113.2")},
		{IP: net.ParseIP("2001:db8::1")},
	}}
	result := resolveCaptureIPv4Result(context.Background(), resolver)
	if result.FakeIPAnswers != 3 || !reflect.DeepEqual(result.Addresses, []string{"203.0.113.1", "203.0.113.2"}) {
		t.Fatal("unexpected mixed DNS result", result)
	}
	if !reflect.DeepEqual(resolver.hosts, []string{testCaptureHost}) {
		t.Fatal("DNS capture scope expanded", resolver.hosts)
	}
	resolver.failed = true
	result = resolveCaptureIPv4Result(context.Background(), resolver)
	if len(result.Addresses) != 0 || result.FakeIPAnswers != 0 {
		t.Fatal("DNS failure retained prior addresses or warning", result)
	}
}

func TestRedirectRulesRequireDestinationSet(t *testing.T) {
	script, err := redirectSetupScript("192.168.1.100", "17891", []string{"203.0.113.1"})
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{"type ipv4_addr; flags timeout; timeout 120s;", "ip saddr 192.168.1.100 ip daddr @tls_targets tcp dport 443", "redirect to :17891", "add element inet zero_radar tls_targets { 203.0.113.1 }"} {
		if !strings.Contains(script, fragment) {
			t.Fatal("missing redirect constraint", fragment)
		}
	}
	empty, err := redirectRefreshScript(nil)
	if err != nil || empty != "flush set inet zero_radar tls_targets\n" {
		t.Fatal("empty DNS set must bypass all new flows")
	}
	updated, err := redirectRefreshScript([]string{"203.0.113.2"})
	if err != nil || !strings.HasPrefix(updated, empty) || strings.Count(updated, "\n") != 2 {
		t.Fatal("refresh must be one flush/add transaction")
	}
	for _, input := range []string{"203.0.113.1; flush ruleset", "2001:db8::1", "127.000.0.1"} {
		if _, err := redirectRefreshScript([]string{input}); err == nil {
			t.Fatal("unsafe IP accepted", input)
		}
	}
	for _, input := range []struct{ device, port string }{{"::1", "17891"}, {"192.168.1.100", "0"}, {"192.168.1.100", "65536"}} {
		if _, err := redirectSetupScript(input.device, input.port, nil); err == nil {
			t.Fatal("unsafe redirect accepted")
		}
	}
	if redirectEntryLifetime <= redirectRefreshInterval {
		t.Fatal("entries expire before one scheduled refresh")
	}
}

func TestRedirectRefreshSurvivesFailureAndStops(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	updates := make(chan string, 8)
	done := make(chan struct{})
	go func() {
		defer close(done)
		maintainRedirect(ctx, time.Millisecond, func(context.Context) []string { return nil }, func(_ context.Context, script string) error {
			updates <- script
			return errors.New("atomic nft update rejected; existing entries retain timeout")
		})
	}()
	for i := 0; i < 2; i++ {
		select {
		case script := <-updates:
			if script != "flush set inet zero_radar tls_targets\n" {
				t.Fatal("failed resolution did not clear targets")
			}
		case <-time.After(time.Second):
			t.Fatal("refresh did not continue after failure")
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("refresh goroutine did not exit")
	}
}
