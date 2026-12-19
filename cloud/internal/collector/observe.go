package collector

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Observer struct {
	mu                sync.RWMutex
	targets           map[string]bool
	generation        uint64
	Sink              func(map[string]any) error
	Match             string
	MatchHint         string
	resolving         bool
	resolveTargetsFn  func(context.Context, []string, int) map[string]bool
	Closed            map[string]bool
	pending           []pendingPacket
	pendingBytes      int
	TargetPort        func() uint32
	tgcpFlows         map[string]time.Time
	framePending      []pendingCaptureFrame
	framePendingBytes int
}
type pendingPacket struct {
	target string
	at     time.Time
	size   int
	row    map[string]any
}

func (o *Observer) HTTP(ctx context.Context, method, rawURL string, body []byte) {
	u, e := url.Parse(rawURL)
	if e != nil || captureResource(method, u) == "" {
		return
	}
	emit := func(v map[string]any) {
		v["logged_at"] = time.Now().UTC().Format(time.RFC3339Nano)
		if o.Sink != nil {
			_ = o.Sink(v)
		}
	}
	var b map[string]any
	if json.Unmarshal(body, &b) != nil {
		return
	}
	mid, _ := b["MatchID"].(string)
	resource := captureResource(method, u)
	if !uuidPath(mid) {
		return
	}
	if resource == "players" {
		o.mu.Lock()
		if o.Closed == nil {
			o.Closed = map[string]bool{}
		}
		if !o.Closed[mid] && o.MatchHint != mid {
			o.MatchHint = mid
			o.Match = ""
			o.targets = map[string]bool{}
			o.resolving = false
			o.pending = nil
			o.pendingBytes = 0
			o.generation++
		}
		closed := o.Closed[mid]
		o.mu.Unlock()
		if !closed {
			emit(map[string]any{"event": "http_response", "url": u.Scheme + "://" + u.Host + "/core-game/v1/players", "response": map[string]any{"body_json": map[string]any{"MatchID": mid}}})
		}
		return
	}
	if resource != "matches" || !strings.EqualFold(mid, strings.TrimPrefix(u.Path, "/core-game/v1/matches/")) {
		return
	}
	o.mu.Lock()
	if o.Closed != nil && o.Closed[mid] || o.MatchHint != "" && o.MatchHint != mid {
		o.mu.Unlock()
		return
	}
	if o.MatchHint == "" {
		o.MatchHint = mid
	}
	o.mu.Unlock()
	safe := map[string]any{}
	for _, k := range []string{"MatchID", "MapID", "State"} {
		if v, ok := b[k].(string); ok && len(v) <= 512 {
			safe[k] = v
		}
	}
	if ps, ok := b["Players"].([]any); ok {
		list := []any{}
		for _, v := range ps[:min(len(ps), 64)] {
			p, ok := v.(map[string]any)
			if !ok {
				continue
			}
			small := map[string]any{}
			for _, k := range []string{"Subject", "TeamID", "CharacterID"} {
				if v, ok := p[k].(string); ok && len(v) <= 128 {
					small[k] = v
				}
			}
			if v, ok := p["IsAssociated"].(bool); ok {
				small["IsAssociated"] = v
			}
			list = append(list, small)
		}
		safe["Players"] = list
	}
	if details, ok := b["ConnectionDetails"].(map[string]any); ok {
		small := map[string]any{}
		for _, k := range []string{"GameServerHost", "GameServerFallbackHost"} {
			if v, ok := details[k].(string); ok && len(v) <= 253 {
				small[k] = v
			}
		}
		if v, ok := details["PlayerKey"].(string); ok && len(v) <= 88 {
			if decoded, err := base64.StdEncoding.DecodeString(v); err == nil && len(decoded) == 64 {
				small["PlayerKey"] = v
			}
		}
		if port := fmtPort(details["GameServerPort"]); port != 0 {
			small["GameServerPort"] = port
		}
		if hosts, ok := details["GameServerHosts"].([]any); ok {
			list := []any{}
			for _, v := range hosts[:min(len(hosts), 16)] {
				if host, ok := v.(string); ok && len(host) <= 253 {
					list = append(list, host)
				}
			}
			small["GameServerHosts"] = list
		}
		safe["ConnectionDetails"] = small
	}
	// Queue match material before enabling its UDP endpoints.
	emit(map[string]any{"event": "http_response", "url": u.Scheme + "://" + u.Host + u.Path, "response": map[string]any{"body_json": safe}})
	if details, ok := safe["ConnectionDetails"].(map[string]any); ok {
		mid, _ := b["MatchID"].(string)
		port := fmtPort(details["GameServerPort"])
		key, _ := details["PlayerKey"].(string)
		decoded, err := base64.StdEncoding.DecodeString(key)
		if err == nil && len(decoded) == 64 && port > 0 && mid != "" {
			o.mu.Lock()
			if o.Match != mid {
				o.targets = map[string]bool{}
				o.resolving = false
				o.generation++
			}
			o.Match = mid
			gen := o.generation
			startResolve := len(o.targets) == 0 && !o.resolving
			if startResolve {
				o.resolving = true
			}
			o.mu.Unlock()
			hosts := []string{}
			for _, k := range []string{"GameServerHost", "GameServerFallbackHost"} {
				if h, ok := details[k].(string); ok {
					hosts = append(hosts, h)
				}
			}
			if list, ok := details["GameServerHosts"].([]any); ok {
				for _, v := range list {
					if h, ok := v.(string); ok {
						hosts = append(hosts, h)
					}
				}
			}
			if startResolve {
				resolve := func() {
					resolver := o.resolveTargetsFn
					if resolver == nil {
						resolver = resolveTargets
					}
					targets := resolver(context.Background(), hosts, port)
					o.mu.Lock()
					if o.generation == gen {
						o.resolving = false
						o.targets = targets
						for _, packet := range o.pending {
							if targets[packet.target] && time.Since(packet.at) < 10*time.Second && o.Sink != nil {
								_ = o.Sink(packet.row)
							}
						}
						o.pending = nil
						o.pendingBytes = 0
					}
					o.mu.Unlock()
				}
				hasHostname := false
				for _, host := range hosts {
					if net.ParseIP(host) == nil {
						hasHostname = true
						break
					}
				}
				if hasHostname {
					go resolve()
				} else {
					resolve()
				}
			}
		}
	}
	if state, _ := b["State"].(string); state == "POST_GAME" || state == "FINISHED" || state == "ENDED" || state == "CLOSED" || state == "ABANDONED" {
		mid, _ := b["MatchID"].(string)
		o.mu.Lock()
		if o.Closed == nil {
			o.Closed = map[string]bool{}
		}
		o.Closed[mid] = true
		if len(o.Closed) > 128 {
			for old := range o.Closed {
				if old != mid {
					delete(o.Closed, old)
					break
				}
			}
		}
		if mid == o.Match {
			o.targets = map[string]bool{}
			o.Match = ""
			o.resolving = false
		}
		if mid == o.MatchHint {
			o.MatchHint = ""
		}
		o.generation++
		o.pending = nil
		o.pendingBytes = 0
		o.mu.Unlock()
	}
}
func fmtPort(v any) int {
	switch x := v.(type) {
	case int:
		if x > 0 && x < 65536 {
			return x
		}
	case float64:
		if x == float64(int(x)) && x > 0 && x < 65536 {
			return int(x)
		}
	case string:
		n, _ := strconv.Atoi(x)
		if n > 0 && n < 65536 {
			return n
		}
	}
	return 0
}

func resolveTargets(ctx context.Context, hosts []string, port int) map[string]bool {
	targets := map[string]bool{}
	if port == 0 {
		return targets
	}
	lookup, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	type result struct {
		host string
		ips  []net.IPAddr
	}
	results := make(chan result, len(hosts))
	var wg sync.WaitGroup
	seen := map[string]bool{}
	for _, host := range hosts {
		if host == "" || len(host) > 253 || seen[host] {
			continue
		}
		seen[host] = true
		if ip := net.ParseIP(host); ip != nil {
			targets[net.JoinHostPort(ip.String(), strconv.Itoa(port))] = true
			continue
		}
		wg.Add(1)
		go func(host string) {
			defer wg.Done()
			ips, _ := net.DefaultResolver.LookupIPAddr(lookup, host)
			results <- result{host, ips}
		}(host)
	}
	go func() { wg.Wait(); close(results) }()
	for found := range results {
		for _, ip := range found.ips {
			targets[net.JoinHostPort(ip.IP.String(), strconv.Itoa(port))] = true
		}
	}
	return targets
}

func (o *Observer) UDP(data []byte, remote *net.UDPAddr, local *net.UDPAddr, incoming bool) {
	src, dst := local, remote
	if incoming {
		src, dst = remote, local
	}
	row := map[string]any{"event": "udp_packet", "logged_at": time.Now().UTC().Format(time.RFC3339Nano), "src_ip": src.IP.String(), "dst_ip": dst.IP.String(), "src_port": src.Port, "dst_port": dst.Port, "payload_complete": true, "payload_base64": base64.StdEncoding.EncodeToString(data)}
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.targets[remote.String()] {
		for len(o.pending) > 0 && (time.Since(o.pending[0].at) >= 10*time.Second || len(o.pending) >= 512 || o.pendingBytes+len(data) > 4<<20) {
			o.pendingBytes -= o.pending[0].size
			o.pending = o.pending[1:]
		}
		if len(data) <= 65507 {
			o.pending = append(o.pending, pendingPacket{remote.String(), time.Now(), len(data), row})
			o.pendingBytes += len(data)
		}
		return
	}
	if o.Sink != nil {
		_ = o.Sink(row)
	}
}
