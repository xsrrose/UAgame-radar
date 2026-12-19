package collector

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestSlowAuthorizationDoesNotPauseOrDropUploads(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	var requests atomic.Int32
	received := make(chan int, 128)
	var socketFailed atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("/api/session", func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		once.Do(func() { close(started) })
		select {
		case <-release:
			w.WriteHeader(http.StatusUnauthorized)
		case <-r.Context().Done():
		}
	})
	mux.HandleFunc("/ingest", func(w http.ResponseWriter, r *http.Request) {
		c, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		if c.WriteJSON(map[string]any{"ready": true, "room": "fixture"}) != nil {
			return
		}
		var last uint64
		for {
			var v struct {
				Seq    uint64            `json:"seq"`
				Ping   bool              `json:"ping"`
				Events []json.RawMessage `json:"events"`
			}
			if c.ReadJSON(&v) != nil {
				return
			}
			if v.Ping {
				if c.WriteJSON(map[string]bool{"pong": true}) != nil {
					return
				}
				continue
			}
			if v.Seq != last+1 {
				socketFailed.Store(true)
			}
			last = v.Seq
			for _, raw := range v.Events {
				var event struct {
					Number int `json:"number"`
				}
				if json.Unmarshal(raw, &event) != nil {
					socketFailed.Store(true)
				}
				received <- event.Number
			}
			if c.WriteJSON(map[string]uint64{"ack": v.Seq}) != nil {
				return
			}
		}
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	up, err := connect(ctx, server.URL, Login{Token: "fixture", Room: "fixture", Expires: time.Now().Add(time.Hour)}, 20*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("authorization did not start")
	}
	for i := 0; i < 100; i++ {
		if err := up.Feed(map[string]any{"event": "udp_packet", "number": i}); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 100; i++ {
		select {
		case actual := <-received:
			if actual != i {
				t.Fatalf("event lost or reordered: wanted %d got %d", i, actual)
			}
		case <-time.After(time.Second):
			t.Fatal("upload blocked on pending authorization")
		}
	}
	time.Sleep(80 * time.Millisecond)
	if requests.Load() != 1 {
		t.Fatal("overlapping authorization requests")
	}
	if up.Dropped.Load() != 0 || socketFailed.Load() {
		t.Fatal("upload dropped events or changed batch order")
	}
	close(release)
	select {
	case <-up.Done():
	case <-ctx.Done():
		t.Fatal("rejected authorization did not stop capture")
	}
	if up.Error() != "卡密已失效" {
		t.Fatalf("unexpected error: %s", up.Error())
	}
}
