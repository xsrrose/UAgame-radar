package collector

import (
	"encoding/binary"
	"net"
)

type capturedUDP struct {
	payload       []byte
	remote, local *net.UDPAddr
	incoming      bool
}

func parseCapturedUDP(frame []byte, device net.IP) (capturedUDP, bool) {
	var zero capturedUDP
	if len(frame) < 14 || device == nil {
		return zero, false
	}
	offset := 14
	etherType := binary.BigEndian.Uint16(frame[12:14])
	for etherType == 0x8100 || etherType == 0x88a8 {
		if len(frame) < offset+4 {
			return zero, false
		}
		etherType = binary.BigEndian.Uint16(frame[offset+2 : offset+4])
		offset += 4
	}
	switch etherType {
	case 0x0800:
		return parseCapturedIPv4(frame[offset:], device)
	case 0x86dd:
		return parseCapturedIPv6(frame[offset:], device)
	default:
		return zero, false
	}
}

func parseCapturedIPv4(packet []byte, device net.IP) (capturedUDP, bool) {
	var zero capturedUDP
	if len(packet) < 28 || packet[0]>>4 != 4 || packet[9] != 17 {
		return zero, false
	}
	header := int(packet[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(packet[2:4]))
	if header < 20 || total < header+8 || total > len(packet) || binary.BigEndian.Uint16(packet[6:8])&0x3fff != 0 {
		return zero, false
	}
	src := net.IP(append([]byte(nil), packet[12:16]...))
	dst := net.IP(append([]byte(nil), packet[16:20]...))
	return capturedUDPResult(packet[header:total], src, dst, device)
}

func parseCapturedIPv6(packet []byte, device net.IP) (capturedUDP, bool) {
	var zero capturedUDP
	if len(packet) < 48 || packet[0]>>4 != 6 || packet[6] != 17 {
		return zero, false
	}
	total := 40 + int(binary.BigEndian.Uint16(packet[4:6]))
	if total < 48 || total > len(packet) {
		return zero, false
	}
	src := net.IP(append([]byte(nil), packet[8:24]...))
	dst := net.IP(append([]byte(nil), packet[24:40]...))
	return capturedUDPResult(packet[40:total], src, dst, device)
}

func capturedUDPResult(udp []byte, src, dst, device net.IP) (capturedUDP, bool) {
	var zero capturedUDP
	if len(udp) < 8 {
		return zero, false
	}
	size := int(binary.BigEndian.Uint16(udp[4:6]))
	if size < 8 || size > len(udp) {
		return zero, false
	}
	source := &net.UDPAddr{IP: src, Port: int(binary.BigEndian.Uint16(udp[0:2]))}
	target := &net.UDPAddr{IP: dst, Port: int(binary.BigEndian.Uint16(udp[2:4]))}
	if src.Equal(device) {
		return capturedUDP{payload: udp[8:size], remote: target, local: source}, true
	}
	if dst.Equal(device) {
		return capturedUDP{payload: udp[8:size], remote: source, local: target, incoming: true}, true
	}
	return zero, false
}
