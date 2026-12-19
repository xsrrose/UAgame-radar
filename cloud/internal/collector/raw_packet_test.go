package collector

import (
	"encoding/binary"
	"net"
	"testing"
)

func udpFrame(src, dst net.IP, sourcePort, targetPort int, payload []byte) []byte {
	frame := make([]byte, 14+20+8+len(payload))
	binary.BigEndian.PutUint16(frame[12:14], 0x0800)
	ip := frame[14:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+8+len(payload)))
	ip[9] = 17
	copy(ip[12:16], src.To4())
	copy(ip[16:20], dst.To4())
	udp := ip[20:]
	binary.BigEndian.PutUint16(udp[0:2], uint16(sourcePort))
	binary.BigEndian.PutUint16(udp[2:4], uint16(targetPort))
	binary.BigEndian.PutUint16(udp[4:6], uint16(8+len(payload)))
	copy(udp[8:], payload)
	return frame
}

func TestPassiveUDPCaptureFiltersDeviceAndDirection(t *testing.T) {
	device := net.ParseIP("192.168.1.100")
	out, ok := parseCapturedUDP(udpFrame(device, net.ParseIP("203.0.113.9"), 51000, 7000, []byte("out")), device)
	if !ok || out.incoming || out.remote.String() != "203.0.113.9:7000" || string(out.payload) != "out" {
		t.Fatalf("outgoing packet mismatch: %#v %v", out, ok)
	}
	in, ok := parseCapturedUDP(udpFrame(net.ParseIP("203.0.113.9"), device, 7000, 51000, []byte("in")), device)
	if !ok || !in.incoming || in.remote.String() != "203.0.113.9:7000" || string(in.payload) != "in" {
		t.Fatalf("incoming packet mismatch: %#v %v", in, ok)
	}
	if _, ok = parseCapturedUDP(udpFrame(net.ParseIP("192.168.1.101"), net.ParseIP("203.0.113.9"), 51000, 7000, []byte("other")), device); ok {
		t.Fatal("captured a different LAN device")
	}
}
