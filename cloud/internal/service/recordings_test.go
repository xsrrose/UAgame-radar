package service

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func recordingTestSetup(t *testing.T, limit int64) (*Service, *httptest.Server, *testProvider) {
	t.Helper()
	p := &testProvider{cards: map[string]License{"card-one": {ID: "one", Expires: time.Now().Add(time.Hour)}, "card-two": {ID: "two", Expires: time.Now().Add(time.Hour)}}}
	dir := t.TempDir()
	s, err := New(Config{PublicURL: "http://127.0.0.1", AllowHTTP: true, StatePath: filepath.Join(dir, "rooms.json"), RecordingDir: filepath.Join(dir, "records"), RecordingMaxBytes: limit, Provider: p,
		Factory: func(_ context.Context, publish func([]byte)) (Decoder, error) { return &echoDecoder{publish}, nil }})
	if err != nil {
		t.Fatal(err)
	}
	h := httptest.NewServer(s.Handler())
	t.Cleanup(func() { s.Close(); h.Close() })
	return s, h, p
}
func recordingRows(t *testing.T, h *httptest.Server, token string) []any {
	t.Helper()
	return api(t, h, "GET", "/api/recordings", token, "", 200)["recordings"].([]any)
}
func closedRecording(t *testing.T, h *httptest.Server, token string, minimum int) map[string]any {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		rows := recordingRows(t, h, token)
		if len(rows) >= minimum {
			v := rows[0].(map[string]any)
			if v["ended_at"] != nil {
				return v
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("recording did not finish")
	return nil
}
func readRecordingLines(t *testing.T, path string) []map[string]any {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	scan := bufio.NewScanner(z)
	scan.Buffer(make([]byte, 4096), 2<<20)
	var rows []map[string]any
	for scan.Scan() {
		var v map[string]any
		if err := json.Unmarshal(scan.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, v)
	}
	if err := scan.Err(); err != nil {
		t.Fatal(err)
	}
	return rows
}
func TestRecordingIsolationReconnectAndRestart(t *testing.T) {
	s, h, _ := recordingTestSetup(t, 16<<20)
	a := loginTest(t, h, "card-one", "capture")
	av := loginTest(t, h, "card-one", "viewer")
	bv := loginTest(t, h, "card-two", "viewer")
	at := av["token"].(string)
	bt := bv["token"].(string)
	c := wsTest(t, h, "/ingest", a["token"].(string))
	readJSONTest(t, c)
	for seq := 1; seq <= 2; seq++ {
		err := c.WriteJSON(map[string]any{"seq": seq, "events": []any{map[string]any{"event": "udp_packet", "payload_base64": "YQ==", "matchId": "test-match", "marker": "private-one"}}})
		if err != nil {
			t.Fatal(err)
		}
		if readJSONTest(t, c)["ack"] != float64(seq) {
			t.Fatal("missing ack")
		}
	}
	c.Close()
	row := closedRecording(t, h, at, 1)
	id := row["id"].(string)
	if row["state"] != "complete" || row["batches"] != float64(2) || row["frames"] != float64(2) {
		t.Fatalf("bad recording: %v", row)
	}
	if len(recordingRows(t, h, bt)) != 0 {
		t.Fatal("cross card listing")
	}
	api(t, h, "GET", "/api/recordings/"+id+"/frames", bt, "", 404)
	api(t, h, "GET", "/api/recordings", "", "", 401)
	api(t, h, "GET", "/api/recordings", a["token"].(string), "", 403)
	api(t, h, "GET", "/api/recordings/"+id+"/events", at, "", 404)
	share := api(t, h, "POST", "/api/share", at, "", 200)
	secret := strings.Split(share["url"].(string), "#share=")[1]
	req, _ := http.NewRequest("POST", h.URL+"/api/share/exchange", strings.NewReader(`{"token":"`+secret+`"}`))
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	st := res.Cookies()[0].Value
	res.Body.Close()
	api(t, h, "GET", "/api/recordings", st, "", 403)
	api(t, h, "GET", "/api/recordings/"+id+"/frames", st, "", 403)
	dir := filepath.Join(s.cfg.RecordingDir, hash("one"), id)
	frames := readRecordingLines(t, filepath.Join(dir, "frames.jsonl.gz"))
	events := readRecordingLines(t, filepath.Join(dir, "events.jsonl.gz"))
	if len(frames) != 2 || len(events) != 2 || frames[0]["at"] == nil || events[0]["data"].(map[string]any)["seq"] != float64(1) {
		t.Fatal("recording content mismatch")
	}
	req, _ = http.NewRequest("GET", h.URL+"/api/recordings/"+id+"/frames", nil)
	req.Header.Set("Authorization", "Bearer "+at)
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != 200 {
		t.Fatal(res.StatusCode)
	}
	z, err := gzip.NewReader(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(z)
	z.Close()
	res.Body.Close()
	if err != nil || !strings.Contains(string(data), "private-one") {
		t.Fatal("download mismatch", err)
	}
	c = wsTest(t, h, "/ingest", a["token"].(string))
	readJSONTest(t, c)
	c.WriteJSON(map[string]any{"seq": 1, "events": []any{map[string]any{"event": "udp_packet", "payload_base64": "Yg==", "matchId": "another-match"}}})
	readJSONTest(t, c)
	c.Close()
	closedRecording(t, h, at, 2)
	cfg := s.cfg
	s.Close()
	// A newly assigned room for the same stable license must retain its archive.
	cfg.StatePath = filepath.Join(t.TempDir(), "new-rooms.json")
	again, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	h2 := httptest.NewServer(again.Handler())
	defer h2.Close()
	newOwner := loginTest(t, h2, "card-one", "viewer")
	if newOwner["room"] == av["room"] || len(recordingRows(t, h2, newOwner["token"].(string))) != 2 {
		t.Fatal("stable card archive lost")
	}
}
func TestRecordingQuotaDoesNotStopIngest(t *testing.T) {
	s, h, _ := recordingTestSetup(t, 1)
	a := loginTest(t, h, "card-one", "capture")
	v := loginTest(t, h, "card-one", "viewer")
	c := wsTest(t, h, "/ingest", a["token"].(string))
	readJSONTest(t, c)
	for seq := 1; seq <= 4; seq++ {
		c.WriteJSON(map[string]any{"seq": seq, "events": []any{map[string]any{"event": "udp_packet", "payload_base64": "YQ=="}}})
		if readJSONTest(t, c)["ack"] != float64(seq) {
			t.Fatal("quota blocked realtime")
		}
	}
	c.Close()
	row := closedRecording(t, h, v["token"].(string), 1)
	if row["state"] != "incomplete" || row["error"] == nil || s.recordings.used.Load() > 1 {
		t.Fatal("quota not enforced", row)
	}
}
func TestRecordingExpiryAndCrashRecovery(t *testing.T) {
	s, h, p := recordingTestSetup(t, 16<<20)
	v := loginTest(t, h, "card-one", "viewer")
	token := v["token"].(string)
	id := strings.Repeat("a", 32)
	dir := filepath.Join(s.cfg.RecordingDir, hash("one"), id)
	os.MkdirAll(dir, 0700)
	if err := writeRecordingIndex(dir, recordingInfo{ID: id, State: "recording", Started: time.Now()}); err != nil {
		t.Fatal(err)
	}
	recovered, err := newRecordingStore(s.cfg.RecordingDir, 16<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer recovered.close()
	row := recordingRows(t, h, token)[0].(map[string]any)
	if row["state"] != "incomplete" || row["error"] != "server_interrupted" {
		t.Fatal("crash falsely marked complete")
	}
	p.mu.Lock()
	l := p.cards["card-one"]
	l.Disabled = true
	p.cards["card-one"] = l
	p.mu.Unlock()
	api(t, h, "GET", "/api/recordings", token, "", 401)
	api(t, h, "GET", "/api/recordings/"+id+"/frames", token, "", 401)
	if _, err := os.Stat(filepath.Join(dir, "index.json")); err != nil {
		t.Fatal("expiry deleted recording")
	}
}
func TestRecordingQueueIsBounded(t *testing.T) {
	r := &captureRecording{queue: make(chan recordingItem, 1)}
	r.submit("events", []byte(`{"a":1}`))
	r.submit("events", []byte(`{"a":2}`))
	r.submit("events", make([]byte, recordingQueueBytes+1))
	if r.dropped.Load() != 2 || r.queued.Load() != 7 {
		t.Fatal("unbounded queue accounting")
	}
	r.close()
	r.submit("events", []byte(`{}`))
}
