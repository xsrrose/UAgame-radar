package collector

import (
	"net"
	"sync/atomic"
	"testing"
)

func TestSelectedFrameAndDeferredUDPPort(t *testing.T) {
	device := net.ParseIP("192.168.1.100")
	first := udpFrame(device, net.ParseIP("203.0.113.9"), 51000, 7000, []byte("first"))
	meta, ok := inspectSelectedFrame(first, device)
	if !ok || meta.protocol != 17 || meta.sourcePort != 51000 || meta.destinationPort != 7000 {
		t.Fatalf("unexpected selected frame: %#v ok=%v", meta, ok)
	}
	var port atomic.Uint32
	events := []map[string]any{}
	observer := &Observer{
		TargetPort: port.Load,
		Sink: func(row map[string]any) error {
			events = append(events, row)
			return nil
		},
	}
	observer.Frame(first, meta)
	if len(events) != 0 {
		t.Fatal("UDP was uploaded before the allocated port was known")
	}
	port.Store(7000)
	second := udpFrame(net.ParseIP("203.0.113.9"), device, 7000, 51000, []byte("second"))
	secondMeta, _ := inspectSelectedFrame(second, device)
	observer.Frame(second, secondMeta)
	if len(events) != 2 {
		t.Fatalf("expected buffered and current matching frames, got %d", len(events))
	}
	for _, event := range events {
		if event["event"] != "pcap_frame" || event["frame_base64"] == "" {
			t.Fatalf("unexpected event: %#v", event)
		}
	}
}

func TestTGCPFlowTracksBothDirections(t *testing.T) {
	events := 0
	observer := &Observer{Sink: func(map[string]any) error { events++; return nil }}
	flow := "192.168.1.100:50000|203.0.113.9:28062"
	observer.Frame([]byte("ignored"), selectedFrame{protocol: 6, tcpPayload: []byte("not tgcp"), flow: flow})
	if events != 0 {
		t.Fatal("non-TGCP TCP payload was uploaded")
	}
	observer.Frame([]byte("hello"), selectedFrame{protocol: 6, tcpPayload: []byte("3f-client"), flow: flow})
	observer.Frame([]byte("reply"), selectedFrame{protocol: 6, tcpPayload: []byte("server-data"), flow: flow})
	if events != 2 {
		t.Fatalf("expected both TGCP directions after flow detection, got %d", events)
	}
}
