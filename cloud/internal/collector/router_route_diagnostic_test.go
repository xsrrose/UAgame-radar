package collector

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

type diagnosticDNS struct{ address string }

func (r diagnosticDNS) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return []net.IPAddr{{IP: net.ParseIP(r.address)}}, nil
}

// A third-party fake-IP DNS answer must remain on its original proxy route.
func TestRouterFakeIPDNSDiagnostic(t *testing.T) {
	addresses := resolveCaptureIPv4(context.Background(), diagnosticDNS{"198.18.0.42"})
	script, err := redirectSetupScript("192.0.2.2", "17891", addresses)
	if err != nil || len(addresses) != 0 || strings.Contains(script, "198.18.0.42") || strings.Contains(script, "add element") {
		t.Fatalf("fake-IP DNS answer entered transparent interception: %v %v", addresses, err)
	}
}

func TestTLSUpstreamUsesOriginalTargetWithoutHostDNS(t *testing.T) {
	for _, ip := range []string{"203.0.113.42", "198.18.0.42"} {
		t.Run(ip, func(t *testing.T) {
			p := startProxy(t, func(map[string]any) error { t.Error("failed request observed"); return nil })
			dialed := make(chan string, 8)
			p.Dial = func(ctx context.Context, network, target string) (net.Conn, error) {
				select {
				case dialed <- target:
				default:
					t.Error("unexpected repeated dial")
				}
				return nil, errors.New("diagnostic stop before any external dial")
			}
			conn, _ := socks(t, p, 1, &net.UDPAddr{IP: net.ParseIP(ip), Port: 443})
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(3 * time.Second))
			roots := x509.NewCertPool()
			roots.AppendCertsFromPEM(p.CA.PEM)
			client := tls.Client(conn, &tls.Config{ServerName: testCaptureHost, RootCAs: roots})
			if err := client.Handshake(); err == nil {
				t.Fatal("client received substitute TLS despite failed upstream preflight")
			}
			// Both the bounded preflight and untouched-stream fallback must retain
			// the exact original destination; neither may resolve the SNI anew.
			for attempt := 0; attempt < 2; attempt++ {
				select {
				case target := <-dialed:
					if target != net.JoinHostPort(ip, "443") {
						t.Fatal("original destination replaced", target)
					}
				case <-time.After(3 * time.Second):
					t.Fatal("preflight or fallback dial not reached")
				}
			}
			t.Logf("preflight and passthrough retained destination=%s:443", ip)
			client.Close()
			p.Close()
		})
	}
}

func TestTwoTLSCollectorsRequireIndependentRootTrustOrPassThrough(t *testing.T) {
	for _, trustSecond := range []bool{false, true} {
		name := "untrusted-router-ca"
		if trustSecond {
			name = "trusted-router-ca"
		}
		t.Run(name, func(t *testing.T) {
			origin, originRoots, originCertificate := testTLSOrigin(t, testCaptureHost, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				io.WriteString(w, "two TLS hops reached origin")
			}))
			inner := startProxy(t, func(map[string]any) error { t.Error("unrelated response observed"); return nil })
			inner.upstreamRoots = originRoots
			proxyOrigin(inner, origin)
			outer := startProxy(t, func(map[string]any) error { t.Error("unrelated response observed"); return nil })
			outer.upstreamRoots = originRoots.Clone()
			if trustSecond {
				outer.upstreamRoots.AppendCertsFromPEM(inner.CA.PEM)
			}
			outer.Dial = func(ctx context.Context, network, target string) (net.Conn, error) {
				conn, _ := socks(t, inner, 1, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 443})
				return conn, nil
			}
			conn, _ := socks(t, outer, 1, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 443})
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(3 * time.Second))
			// The endpoint already trusts its normal origin. Collector root trust
			// is additional and may be missing on one of the interception hops.
			roots := originRoots.Clone()
			roots.AppendCertsFromPEM(outer.CA.PEM)
			client := tls.Client(conn, &tls.Config{ServerName: testCaptureHost, RootCAs: roots})
			if err := client.Handshake(); err != nil {
				t.Fatal(err)
			}
			io.WriteString(client, "GET /unrelated HTTP/1.1\r\nHost: "+testCaptureHost+"\r\nConnection: close\r\n\r\n")
			response, err := http.ReadResponse(bufio.NewReader(client), nil)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(response.Body)
			response.Body.Close()
			if err != nil || string(body) != "two TLS hops reached origin" {
				t.Fatal("two-hop request did not reach origin", err)
			}
			if !trustSecond {
				if !outer.TLSStatus().Disabled || !inner.TLSStatus().Disabled {
					t.Fatal("untrusted interception was not paused on both hops")
				}
				if !bytes.Equal(client.ConnectionState().PeerCertificates[0].Raw, originCertificate) {
					t.Fatal("untrusted two-hop fallback replaced the original certificate")
				}
				t.Log("missing second collector trust safely restored the original certificate")
			} else if outer.TLSStatus().Disabled || inner.TLSStatus().Disabled {
				t.Fatal("fully trusted two-hop interception unexpectedly paused")
			}
			client.Close()
			outer.Close()
			inner.Close()
		})
	}
}
