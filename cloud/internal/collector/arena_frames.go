package collector

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"net"
	"sort"
	"strconv"
	"time"
)

type selectedFrame struct {
	protocol                    uint8
	source, destination         net.IP
	sourcePort, destinationPort int
	tcpPayload                  []byte
	flow                        string
}

type pendingCaptureFrame struct {
	at    time.Time
	size  int
	portA int
	portB int
	frame []byte
}

func inspectSelectedFrame(frame []byte, device net.IP) (selectedFrame, bool) {
	var result selectedFrame
	if len(frame) < 14 || device == nil {
		return result, false
	}
	offset := 14
	etherType := binary.BigEndian.Uint16(frame[12:14])
	for etherType == 0x8100 || etherType == 0x88a8 {
		if len(frame) < offset+4 {
			return result, false
		}
		etherType = binary.BigEndian.Uint16(frame[offset+2 : offset+4])
		offset += 4
	}
	var packet []byte
	switch etherType {
	case 0x0800:
		packet = frame[offset:]
		if len(packet) < 20 || packet[0]>>4 != 4 {
			return result, false
		}
		header := int(packet[0]&0x0f) * 4
		total := int(binary.BigEndian.Uint16(packet[2:4]))
		if header < 20 || total < header || total > len(packet) || binary.BigEndian.Uint16(packet[6:8])&0x3fff != 0 {
			return result, false
		}
		result.protocol = packet[9]
		result.source = net.IP(append([]byte(nil), packet[12:16]...))
		result.destination = net.IP(append([]byte(nil), packet[16:20]...))
		packet = packet[header:total]
	case 0x86dd:
		packet = frame[offset:]
		if len(packet) < 40 || packet[0]>>4 != 6 || (packet[6] != 6 && packet[6] != 17) {
			return result, false
		}
		total := 40 + int(binary.BigEndian.Uint16(packet[4:6]))
		if total < 40 || total > len(packet) {
			return result, false
		}
		result.protocol = packet[6]
		result.source = net.IP(append([]byte(nil), packet[8:24]...))
		result.destination = net.IP(append([]byte(nil), packet[24:40]...))
		packet = packet[40:total]
	default:
		return result, false
	}
	if !result.source.Equal(device) && !result.destination.Equal(device) {
		return result, false
	}
	if len(packet) < 8 || (result.protocol != 6 && result.protocol != 17) {
		return result, false
	}
	result.sourcePort = int(binary.BigEndian.Uint16(packet[:2]))
	result.destinationPort = int(binary.BigEndian.Uint16(packet[2:4]))
	if result.protocol == 6 {
		if len(packet) < 20 {
			return result, false
		}
		header := int(packet[12]>>4) * 4
		if header < 20 || header > len(packet) {
			return result, false
		}
		result.tcpPayload = packet[header:]
		endpoints := []string{
			net.JoinHostPort(result.source.String(), strconv.Itoa(result.sourcePort)),
			net.JoinHostPort(result.destination.String(), strconv.Itoa(result.destinationPort)),
		}
		sort.Strings(endpoints)
		result.flow = endpoints[0] + "|" + endpoints[1]
	}
	return result, true
}

func captureFrameEvent(frame []byte, at time.Time) map[string]any {
	return map[string]any{
		"event":        "pcap_frame",
		"logged_at":    at.UTC().Format(time.RFC3339Nano),
		"datalink":     1,
		"frame_base64": base64.StdEncoding.EncodeToString(frame),
	}
}

func (o *Observer) Frame(frame []byte, meta selectedFrame) {
	if o == nil || o.Sink == nil {
		return
	}
	now := time.Now()
	if meta.protocol == 6 {
		if len(meta.tcpPayload) == 0 {
			return
		}
		o.mu.Lock()
		if o.tgcpFlows == nil {
			o.tgcpFlows = map[string]time.Time{}
		}
		if bytes.HasPrefix(meta.tcpPayload, []byte("3f")) {
			o.tgcpFlows[meta.flow] = now
		}
		tracked := !o.tgcpFlows[meta.flow].IsZero()
		for key, seen := range o.tgcpFlows {
			if now.Sub(seen) > 10*time.Minute {
				delete(o.tgcpFlows, key)
			}
		}
		o.mu.Unlock()
		if tracked {
			_ = o.Sink(captureFrameEvent(frame, now))
		}
		return
	}

	port := uint32(0)
	if o.TargetPort != nil {
		port = o.TargetPort()
	}
	ready := []pendingCaptureFrame{}
	match := port != 0 && (meta.sourcePort == int(port) || meta.destinationPort == int(port))
	o.mu.Lock()
	if port != 0 && len(o.framePending) > 0 {
		for _, pending := range o.framePending {
			if now.Sub(pending.at) <= 10*time.Second && (pending.portA == int(port) || pending.portB == int(port)) {
				ready = append(ready, pending)
			}
		}
		o.framePending = nil
		o.framePendingBytes = 0
	}
	if port == 0 {
		for len(o.framePending) > 0 && (now.Sub(o.framePending[0].at) > 10*time.Second || len(o.framePending) >= 512 || o.framePendingBytes+len(frame) > 4<<20) {
			o.framePendingBytes -= o.framePending[0].size
			o.framePending = o.framePending[1:]
		}
		copyOfFrame := append([]byte(nil), frame...)
		o.framePending = append(o.framePending, pendingCaptureFrame{now, len(copyOfFrame), meta.sourcePort, meta.destinationPort, copyOfFrame})
		o.framePendingBytes += len(copyOfFrame)
	}
	o.mu.Unlock()
	for _, pending := range ready {
		_ = o.Sink(captureFrameEvent(pending.frame, pending.at))
	}
	if match {
		_ = o.Sink(captureFrameEvent(frame, now))
	}
}
