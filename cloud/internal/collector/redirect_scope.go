package collector

import (
	"context"
	"errors"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

const redirectRefreshInterval = 60 * time.Second
const redirectEntryLifetime = 2 * redirectRefreshInterval

type captureResolver interface {
	LookupIPAddr(context.Context, string) ([]net.IPAddr, error)
}

type captureIPv4Resolution struct {
	Addresses     []string
	FakeIPAnswers int
}

// This collector has no third-party fake-IP reverse mapping. Intercepting the
// recognized fake-IP range would replace the owner's routing with a direct
// dial to a synthetic address, so leave those connections on their own route.
func captureFakeIPv4(ip net.IP) bool {
	ip = ip.To4()
	return ip != nil && ip[0] == 198 && (ip[1] == 18 || ip[1] == 19)
}

func resolveCaptureIPv4(ctx context.Context, resolver captureResolver) []string {
	return resolveCaptureIPv4Result(ctx, resolver).Addresses
}

func resolveCaptureIPv4Result(ctx context.Context, resolver captureResolver) captureIPv4Resolution {
	result := captureIPv4Resolution{}
	addresses := map[string]bool{}
	for _, host := range captureTLSHosts {
		lookup, cancel := context.WithTimeout(ctx, 3*time.Second)
		values, err := resolver.LookupIPAddr(lookup, host)
		cancel()
		if err != nil {
			continue
		}
		for _, value := range values {
			if ip := value.IP.To4(); ip != nil {
				if captureFakeIPv4(ip) {
					result.FakeIPAnswers++
					continue
				}
				addresses[ip.String()] = true
			}
		}
	}
	result.Addresses = make([]string, 0, len(addresses))
	for ip := range addresses {
		result.Addresses = append(result.Addresses, ip)
	}
	sort.Strings(result.Addresses)
	return result
}

func redirectSetElements(addresses []string) (string, error) {
	if len(addresses) == 0 {
		return "", nil
	}
	eligible := make([]string, 0, len(addresses))
	for _, address := range addresses {
		ip := net.ParseIP(address)
		if ip == nil || ip.To4() == nil || ip.String() != address {
			return "", errors.New("invalid TLS redirect address")
		}
		if !captureFakeIPv4(ip) {
			eligible = append(eligible, address)
		}
	}
	if len(eligible) == 0 {
		return "", nil
	}
	return "add element inet zero_radar tls_targets { " + strings.Join(eligible, ", ") + " }\n", nil
}

func redirectSetupScript(device, portText string, addresses []string) (string, error) {
	ip := net.ParseIP(device)
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 || ip == nil || ip.To4() == nil {
		return "", errors.New("transparent capture requires a valid IPv4 device and port")
	}
	elements, err := redirectSetElements(addresses)
	if err != nil {
		return "", err
	}
	return "add table inet zero_radar\n" +
		"add set inet zero_radar tls_targets { type ipv4_addr; flags timeout; timeout " + strconv.Itoa(int(redirectEntryLifetime/time.Second)) + "s; }\n" +
		elements +
		"add chain inet zero_radar prerouting { type nat hook prerouting priority dstnat; policy accept; }\n" +
		"add rule inet zero_radar prerouting ip saddr " + ip.String() + " ip daddr @tls_targets tcp dport 443 redirect to :" + strconv.Itoa(port) + "\n", nil
}

func redirectRefreshScript(addresses []string) (string, error) {
	elements, err := redirectSetElements(addresses)
	if err != nil {
		return "", err
	}
	return "flush set inet zero_radar tls_targets\n" + elements, nil
}

func maintainRedirect(ctx context.Context, interval time.Duration, resolve func(context.Context) []string, update func(context.Context, string) error, changes ...<-chan struct{}) {
	timer := time.NewTicker(interval)
	defer timer.Stop()
	var changed <-chan struct{}
	if len(changes) > 0 {
		changed = changes[0]
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		case <-changed:
		}
		script, err := redirectRefreshScript(resolve(ctx))
		if err == nil && ctx.Err() == nil {
			_ = update(ctx, script)
		}
	}
}
