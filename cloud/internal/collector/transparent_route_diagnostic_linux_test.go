//go:build linux

package collector

import (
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
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const diagnosticClientIP = "192.0.2.2"
const diagnosticOriginIP = "203.0.113.2"

// This test has no production caller. Run only under `unshare -n` with the
// explicit gate below. Every network mutation is confined to disposable
// parent/child network namespaces; certificates stay in a test temp directory.
func TestRouterTransparentNetworkNamespace(t *testing.T) {
	if os.Getenv("ZERO_ROUTER_NETNS_TEST") != "1" {
		t.Skip("requires an explicit isolated network namespace")
	}
	self, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	host, err := os.Readlink("/proc/1/ns/net")
	if err != nil || self == host {
		t.Fatal("refusing to modify the initial network namespace")
	}
	for _, command := range []string{"ip", "nft", "unshare"} {
		if _, err := exec.LookPath(command); err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	ca, err := LoadCA(filepath.Join(dir, "origin-ca"))
	if err != nil {
		t.Fatal(err)
	}
	var observed atomic.Int32
	p := startProxy(t, func(map[string]any) error { observed.Add(1); return nil })
	if err := os.WriteFile(filepath.Join(dir, "client-roots.crt"), p.CA.PEM, 0600); err != nil {
		t.Fatal(err)
	}
	p.upstreamRoots = x509.NewCertPool()
	p.upstreamRoots.AppendCertsFromPEM(ca.PEM)
	var dials atomic.Int32
	dialTargets := make(chan string, 4)
	p.Dial = func(ctx context.Context, network, target string) (net.Conn, error) {
		if dials.Add(1) > 2 {
			return nil, errors.New("unexpected repeated upstream dialing")
		}
		dialTargets <- target
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, target)
	}
	if err := p.StartTransparent("0.0.0.0:0", diagnosticClientIP); err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(p.transparent.Addr().String())
	origin := startDiagnosticChild(t, dir, "Origin")
	client := startDiagnosticChild(t, dir, "Client")
	runDiagnosticCommand(t, "ip", "link", "set", "lo", "up")
	setupDiagnosticVeth(t, "zr-origin", "zr-origin-c", "203.0.113.1/24", origin.pid)
	setupDiagnosticVeth(t, "zr-client", "zr-client-c", "192.0.2.1/24", client.pid)
	script, err := redirectSetupScript(diagnosticClientIP, port, []string{diagnosticOriginIP})
	if err != nil {
		t.Fatal(err)
	}
	// Count the exact production NAT rule without changing its match/action.
	script = strings.Replace(script, " redirect to :", " counter redirect to :", 1)
	if err := applyRedirect(context.Background(), script); err != nil {
		t.Fatal(err)
	}
	writeDiagnosticFile(t, filepath.Join(dir, "Origin.ready"), nil)
	waitDiagnosticFile(t, filepath.Join(dir, "origin-listening"))
	writeDiagnosticFile(t, filepath.Join(dir, "Client.ready"), nil)
	client.wait(t)
	origin.wait(t)
	if dials.Load() != 1 {
		t.Fatalf("wanted one upstream dial, got %d", dials.Load())
	}
	if target := <-dialTargets; target != net.JoinHostPort(diagnosticOriginIP, "443") {
		t.Fatalf("original destination replaced: %s", target)
	}
	if observed.Load() != 0 {
		t.Fatal("unrelated diagnostic path was observed")
	}
	var nft struct {
		Items []struct {
			Rule *struct {
				Expr []struct {
					Counter *struct {
						Packets int `json:"packets"`
					} `json:"counter"`
				} `json:"expr"`
			} `json:"rule"`
		} `json:"nftables"`
	}
	output := runDiagnosticCommand(t, "nft", "-j", "list", "table", "inet", "zero_radar")
	if err := json.Unmarshal(output, &nft); err != nil {
		t.Fatal(err)
	}
	var redirected int
	for _, item := range nft.Items {
		if item.Rule != nil {
			for _, expression := range item.Rule.Expr {
				if expression.Counter != nil {
					redirected += expression.Counter.Packets
				}
			}
		}
	}
	if redirected != 1 {
		t.Fatalf("expected one redirected first packet; got %d", redirected)
	}
	result := waitDiagnosticFile(t, filepath.Join(dir, "client-result.json"))
	t.Logf("selected-source → PREROUTING REDIRECT → SO_ORIGINAL_DST → direct TLS origin verified; upstream_dials=1, redirected_first_packets=%d; %s", redirected, result)
}

func TestRouterNamespaceOrigin(t *testing.T) {
	dir := os.Getenv("ZERO_ROUTER_DIAGNOSTIC_ORIGIN")
	if dir == "" {
		t.Skip("network namespace child only")
	}
	prepareDiagnosticChild(t, dir, "Origin", "zr-origin-c", diagnosticOriginIP+"/24", "")
	ca, err := LoadCA(filepath.Join(dir, "origin-ca"))
	if err != nil {
		t.Fatal(err)
	}
	cert, err := ca.leaf(testCaptureHost)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", net.JoinHostPort(diagnosticOriginIP, "443"))
	if err != nil {
		t.Fatal(err)
	}
	listener = tls.NewListener(listener, &tls.Config{Certificates: []tls.Certificate{*cert}})
	done := make(chan struct{}, 1)
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() { done <- struct{}{} }()
		if r.TLS == nil || r.TLS.ServerName != testCaptureHost || r.Host != testCaptureHost {
			t.Error("upstream Host or SNI changed")
		}
		peer, _, _ := net.SplitHostPort(r.RemoteAddr)
		if peer != "203.0.113.1" {
			t.Errorf("unexpected upstream source: %s", peer)
		}
		w.Header().Set("X-Diagnostic-Upstream-Peer", peer)
		io.WriteString(w, "original destination reached")
	}), ReadHeaderTimeout: 5 * time.Second}
	go server.Serve(listener)
	writeDiagnosticFile(t, filepath.Join(dir, "origin-listening"), nil)
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("origin was not reached")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestRouterNamespaceClient(t *testing.T) {
	dir := os.Getenv("ZERO_ROUTER_DIAGNOSTIC_CLIENT")
	if dir == "" {
		t.Skip("network namespace child only")
	}
	prepareDiagnosticChild(t, dir, "Client", "zr-client-c", diagnosticClientIP+"/24", "192.0.2.1")
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(waitDiagnosticFile(t, filepath.Join(dir, "client-roots.crt"))) {
		t.Fatal("ephemeral test root unavailable")
	}
	transport := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{ServerName: testCaptureHost, RootCAs: roots}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second}
	request, _ := http.NewRequest("GET", "https://"+diagnosticOriginIP+"/unrelated-route-diagnostic", nil)
	request.Host = testCaptureHost
	request.Close = true
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || response.StatusCode != 200 || string(body) != "original destination reached" {
		t.Fatal("origin response changed", err)
	}
	if response.Header.Get("X-Diagnostic-Upstream-Peer") != "203.0.113.1" {
		t.Fatal("upstream did not originate from the router namespace")
	}
	result, _ := json.Marshal(map[string]any{"status": response.StatusCode, "origin_ip": diagnosticOriginIP, "upstream_peer": response.Header.Get("X-Diagnostic-Upstream-Peer"), "verified_ephemeral_ca": true})
	writeDiagnosticFile(t, filepath.Join(dir, "client-result.json"), result)
}

type diagnosticChild struct {
	cmd    *exec.Cmd
	output *bytes.Buffer
	pid    string
	waited bool
}

func startDiagnosticChild(t *testing.T, dir, role string) *diagnosticChild {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	cmd := exec.CommandContext(ctx, "unshare", "-n", os.Args[0], "-test.run=^TestRouterNamespace"+role+"$", "-test.v")
	cmd.Env = append(os.Environ(), "ZERO_ROUTER_DIAGNOSTIC_"+strings.ToUpper(role)+"="+dir)
	output := &bytes.Buffer{}
	cmd.Stdout, cmd.Stderr = output, output
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	child := &diagnosticChild{cmd: cmd, output: output}
	t.Cleanup(func() {
		cancel()
		if !child.waited {
			_ = cmd.Wait()
		}
	})
	child.pid = string(waitDiagnosticFile(t, filepath.Join(dir, role+".pid")))
	return child
}

func (child *diagnosticChild) wait(t *testing.T) {
	t.Helper()
	err := child.cmd.Wait()
	child.waited = true
	if err != nil {
		t.Fatalf("diagnostic child failed: %v\n%s", err, child.output.Bytes())
	}
}

func prepareDiagnosticChild(t *testing.T, dir, role, iface, address, gateway string) {
	t.Helper()
	// Child entry points can be selected separately by -test.run. Check their
	// namespace before any command, even when their role environment is set.
	self, selfErr := os.Readlink("/proc/self/ns/net")
	host, hostErr := os.Readlink("/proc/1/ns/net")
	if os.Getenv("ZERO_ROUTER_NETNS_TEST") != "1" || selfErr != nil || hostErr != nil || self == host {
		t.Fatal("refusing diagnostic child outside an explicitly isolated network namespace")
	}
	writeDiagnosticFile(t, filepath.Join(dir, role+".pid"), []byte(strconv.Itoa(os.Getpid())))
	waitDiagnosticFile(t, filepath.Join(dir, role+".ready"))
	runDiagnosticCommand(t, "ip", "link", "set", "lo", "up")
	runDiagnosticCommand(t, "ip", "address", "add", address, "dev", iface)
	runDiagnosticCommand(t, "ip", "link", "set", iface, "up")
	if gateway != "" {
		runDiagnosticCommand(t, "ip", "route", "add", "default", "via", gateway)
	}
}

func setupDiagnosticVeth(t *testing.T, router, child, address, childPID string) {
	t.Helper()
	runDiagnosticCommand(t, "ip", "link", "add", router, "type", "veth", "peer", "name", child)
	runDiagnosticCommand(t, "ip", "link", "set", child, "netns", childPID)
	runDiagnosticCommand(t, "ip", "address", "add", address, "dev", router)
	runDiagnosticCommand(t, "ip", "link", "set", router, "up")
}

func runDiagnosticCommand(t *testing.T, name string, args ...string) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v: %s", name, args, err, output)
	}
	return output
}

func writeDiagnosticFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func waitDiagnosticFile(t *testing.T, path string) []byte {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(path)
		if err == nil {
			return data
		}
		if !os.IsNotExist(err) {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal(fmt.Sprintf("timed out waiting for %s", filepath.Base(path)))
	return nil
}
