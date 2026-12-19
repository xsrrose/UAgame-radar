package collector

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDeviceSources(t *testing.T) {
	leases := "0 02:00:00:00:00:01 192.168.1.2 desktop *\n"
	arp := "192.168.1.10 0x1 0x2 02:00:00:00:00:10 * br-lan\n" +
		"192.168.1.20 0x1 0x0 00:00:00:00:00:00 * br-lan\n" +
		"10.0.0.1 0x1 0x2 02:00:00:00:00:21 * wan\n"
	neighbors := "192.168.1.2 dev br-lan lladdr 02:00:00:00:00:01 REACHABLE\n" +
		"192.168.1.30 dev br-lan lladdr 02:00:00:00:00:30 STALE\n" +
		"192.168.1.31 dev br-lan lladdr 02:00:00:00:00:31 FAILED\n" +
		"192.168.1.32 dev br-lan INCOMPLETE\n" +
		"10.0.0.2 dev wan lladdr 02:00:00:00:00:22 REACHABLE\n"
	items := parseDevices(leases, arp, neighbors, "br-lan", "192.168.1.100")
	if len(items) != 4 {
		t.Fatalf("unexpected devices: %+v", items)
	}
	if items[0].IP != "192.168.1.2" || items[0].Name != "desktop" || items[0].Source != "dhcp" {
		t.Fatalf("lost DHCP identity: %+v", items[0])
	}
	if items[1].IP != "192.168.1.10" || items[2].IP != "192.168.1.30" {
		t.Fatalf("missing static devices: %+v", items)
	}
	if items[3].Source != "selected" {
		t.Fatalf("lost saved selection: %+v", items[3])
	}
}

func TestDiscoveryTargets(t *testing.T) {
	addresses := func(cidrs ...string) []net.Addr {
		var result []net.Addr
		for _, cidr := range cidrs {
			ip, subnet, err := net.ParseCIDR(cidr)
			if err != nil {
				t.Fatal(err)
			}
			subnet.IP = ip
			result = append(result, subnet)
		}
		return result
	}
	for _, tc := range []struct {
		cidr  string
		count int
	}{
		{"192.168.1.1/24", 253}, {"192.168.2.1/16", 253},
		{"192.168.1.1/30", 1}, {"192.168.1.0/31", 1},
		{"192.168.1.1/32", 0}, {"::1/128", 0}, {"127.0.0.1/8", 0},
	} {
		got := discoveryTargets(addresses(tc.cidr))
		if len(got) != tc.count {
			t.Errorf("%s: got %d, want %d", tc.cidr, len(got), tc.count)
		}
	}
	got := discoveryTargets(addresses("192.168.1.1/24", "192.168.1.2/24"))
	if len(got) != 252 {
		t.Fatalf("local addresses or duplicates in scan: %d", len(got))
	}
	if len(discoveryTargets(addresses("192.168.1.1/24", "192.168.2.1/24"))) != 256 {
		t.Fatal("scan limit not applied")
	}
}

func TestDeviceScanAuthorizationAndLock(t *testing.T) {
	c := NewControl(Options{CaptureInterface: "missing-test-interface"})
	defer c.Close()
	request := func(authorized bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/api/devices/scan", nil)
		if authorized {
			r.Header.Set("Authorization", "Bearer "+c.Admin)
		}
		w := httptest.NewRecorder()
		c.Handler().ServeHTTP(w, r)
		return w
	}
	if request(false).Code != 401 {
		t.Fatal("unauthenticated scan allowed")
	}
	c.scanMu.Lock()
	code := request(true).Code
	c.scanMu.Unlock()
	if code != 409 {
		t.Fatal("concurrent scan allowed")
	}
	if request(true).Code != 400 {
		t.Fatal("missing interface accepted")
	}
}
