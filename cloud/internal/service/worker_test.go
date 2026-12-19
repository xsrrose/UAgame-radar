package service

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

const workerLineProbeArgument = "zero-radar-worker-line-probe"

type workerLineProbe struct {
	Records    int    `json:"records"`
	BlankLines int    `json:"blank_lines"`
	Invalid    bool   `json:"invalid"`
	Seq        uint64 `json:"seq"`
	Tick       bool   `json:"tick"`
	EventCount int    `json:"event_count"`
	EventHash  string `json:"event_hash"`
}

func TestWorkerLineProbeProcess(t *testing.T) {
	if os.Args[len(os.Args)-1] != workerLineProbeArgument {
		return
	}
	encoder := json.NewEncoder(os.Stdout)
	if encoder.Encode(map[string]bool{"ready": true}) != nil {
		os.Exit(2)
	}
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 65536), 2<<20)
	var records, blanks int
	for scanner.Scan() {
		line := scanner.Bytes()
		records++
		if len(bytes.TrimSpace(line)) == 0 {
			blanks++
		}
		var envelope struct {
			Seq    uint64            `json:"seq"`
			Tick   bool              `json:"tick"`
			Events []json.RawMessage `json:"events"`
		}
		err := json.Unmarshal(line, &envelope)
		var eventHash string
		if len(envelope.Events) == 1 {
			var compact bytes.Buffer
			if json.Compact(&compact, envelope.Events[0]) == nil {
				digest := sha256.Sum256(compact.Bytes())
				eventHash = hex.EncodeToString(digest[:])
			}
		}
		if encoder.Encode(workerLineProbe{Records: records, BlankLines: blanks, Invalid: err != nil,
			Seq: envelope.Seq, Tick: envelope.Tick, EventCount: len(envelope.Events), EventHash: eventHash}) != nil {
			os.Exit(2)
		}
	}
	if scanner.Err() != nil {
		os.Exit(2)
	}
	os.Exit(0)
}

func TestCommandFactoryWebSocketJSONUsesOneDecoderRecord(t *testing.T) {
	wire := make(chan []byte, 5)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		for i := 0; i < cap(wire); i++ {
			_, payload, err := conn.ReadMessage()
			if err != nil {
				return
			}
			wire <- payload
		}
	}))
	defer server.Close()
	client, response, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http"), nil)
	if response != nil && response.Body != nil {
		response.Body.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	event := json.RawMessage(`{"event":"udp_packet","payload_base64":"AQ==","text":"line\nnext\rend","counter":9007199254740993}`)
	digest := sha256.Sum256(event)
	wantHash := hex.EncodeToString(digest[:])
	for seq := uint64(1); seq <= 5; seq++ {
		if err := client.WriteJSON(map[string]any{"seq": seq, "events": []json.RawMessage{event}}); err != nil {
			t.Fatal(err)
		}
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	observed := make(chan workerLineProbe, 32)
	decoder, err := CommandFactory(executable, "-test.run=^TestWorkerLineProbeProcess$", "--", workerLineProbeArgument)(ctx, func(payload []byte) {
		var probe workerLineProbe
		if json.Unmarshal(payload, &probe) != nil {
			probe.Invalid = true
		}
		observed <- probe
	})
	if err != nil {
		t.Fatal(err)
	}
	defer decoder.Close()
	for i := 0; i < 5; i++ {
		select {
		case payload := <-wire:
			if !bytes.HasSuffix(payload, []byte{'\n'}) || bytes.Count(payload, []byte{'\n'}) != 1 {
				t.Fatal("actual gorilla WriteJSON payload did not contain exactly one terminal LF")
			}
			switch i {
			case 1:
				payload = append(bytes.TrimSpace(payload), '\r', '\n')
			case 2:
				payload = append(append([]byte(" \t\r\n"), payload...), []byte("\r\n \t\n")...)
			case 3:
				payload = bytes.TrimSpace(payload)
			case 4:
				var indented bytes.Buffer
				if err := json.Indent(&indented, payload, "", "  "); err != nil {
					t.Fatal(err)
				}
				payload = indented.Bytes()
			}
			if err := decoder.Feed(payload); err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal("WebSocket fixture did not deliver all frames")
		}
	}
	var batches, ticks, records int
	for batches < 5 || ticks < 1 {
		select {
		case probe := <-observed:
			records++
			if probe.BlankLines != 0 || probe.Invalid {
				t.Fatalf("decoder received an extra empty/invalid line after WebSocket JSON: record=%d blank_lines=%d invalid=%t", probe.Records, probe.BlankLines, probe.Invalid)
			}
			if probe.Records != records {
				t.Fatal("decoder line order changed")
			}
			if probe.Tick {
				ticks++
				if probe.EventCount != 0 || probe.Seq != 0 {
					t.Fatal("tick was merged with an event batch")
				}
			} else {
				batches++
				if probe.Seq != uint64(batches) || probe.EventCount != 1 || probe.EventHash != wantHash {
					t.Fatal("event batch, escaped text, or exact integer changed")
				}
			}
		case <-ctx.Done():
			t.Fatalf("decoder did not receive batches and a clean tick: batches=%d ticks=%d", batches, ticks)
		}
	}
}

func TestProcessFeedRejectsInvalidRecordsWithoutQueuing(t *testing.T) {
	process := &Process{input: make(chan []byte, 8), done: make(chan struct{})}
	for _, input := range []string{"", " \t\r\n", `{"secret":"PRIVATE_SENTINEL"`, `{"seq":1} {"seq":2}`} {
		err := process.Feed([]byte(input))
		if err == nil || err.Error() != "invalid decoder record" {
			t.Fatalf("invalid input must return a fixed safe error, got %v", err)
		}
		if len(process.input) != 0 {
			t.Fatal("invalid input was queued for the decoder")
		}
	}
}

func TestProcessFeedWaitsForCapacity(t *testing.T) {
	process := &Process{input: make(chan []byte, 1), done: make(chan struct{})}
	process.input <- []byte(`{"seq":1}`)
	result := make(chan error, 1)
	go func() { result <- process.Feed([]byte(" {\"seq\":2}\n")) }()
	select {
	case err := <-result:
		t.Fatalf("full queue must wait, got %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	if string(<-process.input) != `{"seq":1}` {
		t.Fatal("queued record changed")
	}
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("feed did not resume when capacity became available")
	}
	if string(<-process.input) != `{"seq":2}` {
		t.Fatal("resumed record changed")
	}
}

func TestProcessQueueWaitStopsAndTimesOut(t *testing.T) {
	for _, stop := range []bool{false, true} {
		process := &Process{input: make(chan []byte, 1), done: make(chan struct{})}
		process.input <- []byte(`{"seq":1}`)
		result := make(chan error, 1)
		go func() { result <- process.enqueue([]byte(`{"seq":2}`), 100*time.Millisecond) }()
		want := "decoder backpressure"
		if stop {
			close(process.done)
			want = "decoder stopped"
		}
		select {
		case err := <-result:
			if err == nil || err.Error() != want {
				t.Fatalf("wanted %s, got %v", want, err)
			}
		case <-time.After(time.Second):
			t.Fatal("queue wait did not terminate")
		}
		if len(process.input) != 1 {
			t.Fatal("queue bound changed")
		}
	}
}
