package collector

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

func deviceIPv4(value string) net.IP {
	ip := net.ParseIP(value).To4()
	if ip == nil || ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() || ip.Equal(net.IPv4bcast) {
		return nil
	}
	return ip
}

func deviceMAC(value string) bool {
	mac, err := net.ParseMAC(value)
	if err != nil || len(mac) != 6 || mac[0]&1 != 0 {
		return false
	}
	for _, b := range mac {
		if b != 0 {
			return true
		}
	}
	return false
}

func parseDevices(leases, arp, neighbors, iface, selected string) []deviceInfo {
	values := map[string]deviceInfo{}
	merge := func(ip, mac, name, source string) {
		parsed := deviceIPv4(ip)
		if parsed == nil || !deviceMAC(mac) {
			return
		}
		ip = parsed.String()
		item := values[ip]
		item.IP, item.MAC = ip, strings.ToLower(mac)
		if name != "" && name != "*" {
			item.Name = name
		}
		if item.Source == "" {
			item.Source = source
		}
		values[ip] = item
	}
	for _, line := range strings.Split(leases, "\n") {
		f := strings.Fields(line)
		if len(f) >= 4 {
			merge(f[2], f[1], f[3], "dhcp")
		}
	}
	for _, line := range strings.Split(arp, "\n") {
		f := strings.Fields(line)
		if len(f) < 6 || iface != "" && f[5] != iface {
			continue
		}
		flags, err := strconv.ParseUint(f[2], 0, 32)
		if err == nil && flags&2 != 0 {
			merge(f[0], f[3], "", "neighbor")
		}
	}
	for _, line := range strings.Split(neighbors, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		var dev, mac string
		failed := false
		for i, field := range f {
			if field == "FAILED" || field == "INCOMPLETE" {
				failed = true
			}
			if i+1 < len(f) {
				if field == "dev" {
					dev = f[i+1]
				}
				if field == "lladdr" {
					mac = f[i+1]
				}
			}
		}
		if !failed && (iface == "" || iface == dev) {
			merge(f[0], mac, "", "neighbor")
		}
	}
	if ip := deviceIPv4(selected); ip != nil {
		if _, ok := values[ip.String()]; !ok {
			values[ip.String()] = deviceInfo{IP: ip.String(), Source: "selected"}
		}
	}
	result := make([]deviceInfo, 0, len(values))
	for _, item := range values {
		result = append(result, item)
	}
	sort.Slice(result, func(i, j int) bool {
		return binary.BigEndian.Uint32(net.ParseIP(result[i].IP).To4()) < binary.BigEndian.Uint32(net.ParseIP(result[j].IP).To4())
	})
	return result
}

func discoverDevices(ctx context.Context, iface, selected string) []deviceInfo {
	leases, _ := os.ReadFile("/tmp/dhcp.leases")
	arp, _ := os.ReadFile("/proc/net/arp")
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	neighbors, _ := exec.CommandContext(ctx, "ip", "-4", "neigh", "show").Output()
	return parseDevices(string(leases), string(arp), string(neighbors), iface, selected)
}

// Probe at most the local /24 within each directly attached IPv4 subnet.
// A bounded sweep refreshes ARP even when a host does not answer ICMP.
func discoveryTargets(addresses []net.Addr) []string {
	local := map[string]bool{}
	for _, addr := range addresses {
		ip, _, err := net.ParseCIDR(addr.String())
		if err == nil {
			local[ip.String()] = true
		}
	}
	seen := map[string]bool{}
	result := []string{}
	for _, addr := range addresses {
		ip, subnet, err := net.ParseCIDR(addr.String())
		if err != nil || deviceIPv4(ip.String()) == nil {
			continue
		}
		ones, bits := subnet.Mask.Size()
		if bits != 32 {
			continue
		}
		if ones < 24 {
			ones = 24
		}
		mask := net.CIDRMask(ones, 32)
		base := binary.BigEndian.Uint32(ip.To4().Mask(mask))
		count := uint32(1) << uint(32-ones)
		for offset := uint32(0); offset < count; offset++ {
			if ones < 31 && (offset == 0 || offset == count-1) {
				continue
			}
			candidate := make(net.IP, 4)
			binary.BigEndian.PutUint32(candidate, base+offset)
			value := candidate.String()
			if !subnet.Contains(candidate) || local[value] || seen[value] {
				continue
			}
			seen[value] = true
			result = append(result, value)
			if len(result) == 256 {
				return result
			}
		}
	}
	return result
}

func (c *Control) scanDevices(w http.ResponseWriter, r *http.Request) {
	if !c.authorized(r) {
		http.Error(w, "denied", 401)
		return
	}
	if !c.scanMu.TryLock() {
		http.Error(w, "设备扫描正在进行", 409)
		return
	}
	defer c.scanMu.Unlock()
	c.mu.Lock()
	ifaceName := c.Options.CaptureInterface
	c.mu.Unlock()
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		http.Error(w, "找不到采集网卡，请检查 capture_interface", 400)
		return
	}
	addresses, err := iface.Addrs()
	if err != nil {
		http.Error(w, "无法读取采集网卡地址", 500)
		return
	}
	targets := discoveryTargets(addresses)
	if len(targets) == 0 {
		http.Error(w, "采集网卡没有可扫描的 IPv4 网段，请手动填写设备 IP", 400)
		return
	}
	ping, err := exec.LookPath("ping")
	if err != nil {
		http.Error(w, "未安装 ping，请手动填写设备 IP", 503)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	jobs := make(chan string, len(targets))
	for _, target := range targets {
		jobs <- target
	}
	close(jobs)
	var workers sync.WaitGroup
	for i := 0; i < 32; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for target := range jobs {
				if ctx.Err() != nil {
					return
				}
				probe, stop := context.WithTimeout(ctx, time.Second)
				_ = exec.CommandContext(probe, ping, "-c", "1", "-W", "1", "-I", ifaceName, target).Run()
				stop()
			}
		}()
	}
	workers.Wait()
	c.mu.Lock()
	selected := c.Options.Device
	c.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"devices": discoverDevices(r.Context(), ifaceName, selected), "selected": selected})
}
