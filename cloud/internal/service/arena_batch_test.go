package service

import "testing"

func TestArenaPCAPFrameBatchValidation(t *testing.T) {
	valid := []byte(`{"seq":1,"events":[{"event":"pcap_frame","logged_at":"2026-12-07T00:00:00Z","datalink":1,"frame_base64":"AQID"}]}`)
	batch, err := validateBatch(valid, 0)
	if err != nil || batch.Seq != 1 || len(batch.Events) != 1 {
		t.Fatalf("valid PCAP frame rejected: batch=%#v err=%v", batch, err)
	}
	if _, err = validateBatch([]byte(`{"seq":1,"events":[{"event":"pcap_frame","frame_base64":""}]}`), 0); err == nil {
		t.Fatal("empty PCAP frame was accepted")
	}
}
