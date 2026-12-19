package service

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/gorilla/websocket"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type testProvider struct {
	mu    sync.Mutex
	cards map[string]License
	err   error
}

func (p *testProvider) Verify(ctx context.Context, card string) (License, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.err != nil {
		return License{}, p.err
	}
	l, ok := p.cards[card]
	if !ok || l.Disabled || !l.Expires.After(time.Now()) {
		return License{}, ErrRejected
	}
	return l, nil
}

type echoDecoder struct{ publish func([]byte) }

func (d *echoDecoder) Feed(b []byte) error {
	var env Envelope
	if e := json.Unmarshal(b, &env); e != nil {
		return e
	}
	d.publish(env.Events[0])
	return nil
}
func (d *echoDecoder) Close() {}
func setup(t *testing.T) (*Service, *httptest.Server, *testProvider) {
	t.Helper()
	p := &testProvider{cards: map[string]License{"card-one": {ID: "one", Expires: time.Now().Add(time.Hour)}, "card-two": {ID: "two", Expires: time.Now().Add(time.Hour)}}}
	s, e := New(Config{PublicURL: "http://127.0.0.1", AllowHTTP: true, StatePath: filepath.Join(t.TempDir(), "rooms.json"), Provider: p, Factory: func(ctx context.Context, publish func([]byte)) (Decoder, error) { return &echoDecoder{publish}, nil }})
	if e != nil {
		t.Fatal(e)
	}
	h := httptest.NewServer(s.Handler())
	t.Cleanup(func() { s.Close(); h.Close() })
	return s, h, p
}
func api(t *testing.T, h *httptest.Server, method, path, token, data string, want int) map[string]any {
	t.Helper()
	r, _ := http.NewRequest(method, h.URL+path, strings.NewReader(data))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	res, e := http.DefaultClient.Do(r)
	if e != nil {
		t.Fatal(e)
	}
	defer res.Body.Close()
	if res.StatusCode != want {
		t.Fatalf("%s %s: got %d want %d", method, path, res.StatusCode, want)
	}
	out := map[string]any{}
	_ = json.NewDecoder(res.Body).Decode(&out)
	return out
}
func loginTest(t *testing.T, h *httptest.Server, card, role string) map[string]any {
	return api(t, h, "POST", "/api/login", "", `{"card":"`+card+`","role":"`+role+`"}`, 200)
}
func wsTest(t *testing.T, h *httptest.Server, path, token string) *websocket.Conn {
	t.Helper()
	c, res, e := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(h.URL, "http")+path, http.Header{"Authorization": []string{"Bearer " + token}})
	if e != nil {
		t.Fatalf("WS %s %v %v", path, e, res)
	}
	t.Cleanup(func() { c.Close() })
	return c
}
func readJSONTest(t *testing.T, c *websocket.Conn) map[string]any {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(4 * time.Second))
	v := map[string]any{}
	if e := c.ReadJSON(&v); e != nil {
		t.Fatal(e)
	}
	return v
}
func TestRoomIsolationAndReconnect(t *testing.T) {
	_, h, _ := setup(t)
	a := loginTest(t, h, "card-one", "capture")
	av := loginTest(t, h, "card-one", "viewer")
	b := loginTest(t, h, "card-two", "capture")
	bv := loginTest(t, h, "card-two", "viewer")
	if a["room"] != av["room"] || a["room"] == b["room"] {
		t.Fatal("card room mapping")
	}
	ca := wsTest(t, h, "/ingest", a["token"].(string))
	cb := wsTest(t, h, "/ingest", b["token"].(string))
	readJSONTest(t, ca)
	readJSONTest(t, cb)
	va := wsTest(t, h, "/ws?room="+b["room"].(string), av["token"].(string))
	vb := wsTest(t, h, "/ws", bv["token"].(string))
	for _, x := range []struct {
		c      *websocket.Conn
		marker string
	}{{ca, "one"}, {cb, "two"}} {
		x.c.WriteJSON(map[string]any{"seq": 1, "events": []any{map[string]any{"event": "udp_packet", "payload_base64": "YQ==", "marker": x.marker}}})
		readJSONTest(t, x.c)
	}
	if readJSONTest(t, va)["marker"] != "one" || readJSONTest(t, vb)["marker"] != "two" {
		t.Fatal("cross room data")
	}
	_, res, e := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(h.URL, "http")+"/ingest", http.Header{"Authorization": []string{"Bearer " + a["token"].(string)}})
	if e == nil || res.StatusCode != 409 {
		t.Fatal("duplicate producer accepted")
	}
	res.Body.Close()
	_, res, e = websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(h.URL, "http")+"/ingest", http.Header{"Authorization": []string{"Bearer " + av["token"].(string)}})
	if e == nil || res.StatusCode != 401 {
		t.Fatal("viewer published")
	}
	res.Body.Close()
	ca.Close()
	v := readJSONTest(t, va)
	if v["status"] != "WAITING_CAPTURE" {
		t.Fatal("disconnect not cleared")
	}
	status := api(t, h, "GET", "/api/session", av["token"].(string), "", 200)
	if status["room"] != a["room"] {
		t.Fatal("disconnect destroyed room")
	}
	newCapture := wsTest(t, h, "/ingest", a["token"].(string))
	readJSONTest(t, newCapture)
}

func TestAnonymousRoomAccessAndIsolation(t *testing.T) {
	p := &testProvider{cards: map[string]License{}}
	s, err := New(Config{PublicURL: "http://127.0.0.1", AllowHTTP: true, AnonymousAccess: true, StatePath: filepath.Join(t.TempDir(), "rooms.json"), Provider: p, Factory: func(ctx context.Context, publish func([]byte)) (Decoder, error) { return &echoDecoder{publish}, nil }})
	if err != nil {
		t.Fatal(err)
	}
	h := httptest.NewServer(s.Handler())
	t.Cleanup(func() { s.Close(); h.Close() })
	one := strings.Repeat("a", 64)
	two := strings.Repeat("b", 64)
	viewer := loginTest(t, h, one, "viewer")
	capture := loginTest(t, h, one, "capture")
	other := loginTest(t, h, two, "viewer")
	if viewer["room"] != capture["room"] || viewer["room"] == other["room"] {
		t.Fatal("anonymous room code mapping/isolation")
	}
	status := api(t, h, "GET", "/api/session", viewer["token"].(string), "", 200)
	if status["anonymous"] != true {
		t.Fatal("anonymous session not identified")
	}
	if got := api(t, h, "GET", "/api/config", "", "", 200); got["anonymous_access"] != true {
		t.Fatal("anonymous access config not exposed")
	}
}
func TestSharingExpiryAndTemporaryFailure(t *testing.T) {
	s, h, p := setup(t)
	owner := loginTest(t, h, "card-one", "viewer")
	token := owner["token"].(string)
	share := api(t, h, "POST", "/api/share", token, "", 200)
	secret := strings.Split(share["url"].(string), "#share=")[1]
	r, _ := http.NewRequest("POST", h.URL+"/api/share/exchange", strings.NewReader(`{"token":"`+secret+`"}`))
	res, e := http.DefaultClient.Do(r)
	if e != nil {
		t.Fatal(e)
	}
	shareToken := res.Cookies()[0].Value
	res.Body.Close()
	v := wsTest(t, h, "/ws", shareToken)
	api(t, h, "POST", "/api/share", shareToken, "", 403)
	api(t, h, "DELETE", "/api/share", token, "", 200)
	api(t, h, "POST", "/api/share/exchange", "", `{"token":"`+secret+`"}`, 401)
	v.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, _, e = v.ReadMessage(); e == nil {
		t.Fatal("revoked viewer stayed open")
	}
	p.mu.Lock()
	p.err = errors.New("temporary outage")
	p.mu.Unlock()
	api(t, h, "GET", "/api/session", token, "", 503)
	s.mu.Lock()
	exists := s.rooms[owner["room"].(string)] != nil
	s.mu.Unlock()
	if !exists {
		t.Fatal("temporary outage deleted room")
	}
	p.mu.Lock()
	p.err = nil
	l := p.cards["card-one"]
	l.Expires = time.Now().Add(150 * time.Millisecond)
	p.cards["card-one"] = l
	p.mu.Unlock()
	api(t, h, "GET", "/api/session", token, "", 200)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		exists = s.rooms[owner["room"].(string)] != nil
		s.mu.Unlock()
		if !exists {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if exists {
		t.Fatal("expiry did not close room")
	}
	api(t, h, "GET", "/api/session", token, "", 401)
}
func TestPersistentRoomAndBatchValidation(t *testing.T) {
	s, h, p := setup(t)
	a := loginTest(t, h, "card-one", "viewer")
	loginTest(t, h, "card-two", "viewer")
	roomID := a["room"].(string)
	cfg := s.cfg
	cfg.Provider = p
	s.Close()
	again, e := New(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer again.Close()
	if again.rooms[roomID] == nil {
		t.Fatal("room not persisted")
	}
	for _, raw := range []string{`{"seq":2,"events":[{"event":"udp_packet"}]}`, `{"seq":1,"events":[{"event":"http_response","url":"https://host/auth"}]}`, `{"seq":1,"events":[{"event":"bogus"}]}`} {
		if _, e := validateBatch([]byte(raw), 0); e == nil {
			t.Fatal("invalid batch accepted")
		}
	}
}

func TestDistributionRequiresOwnerAndSubscriptionIsRemoved(t *testing.T) {
	_, h, _ := setup(t)
	cap := loginTest(t, h, "card-one", "capture")
	owner := loginTest(t, h, "card-one", "viewer")
	status := api(t, h, "GET", "/api/session", owner["token"].(string), "", 200)
	if _, exists := status["subscription_url"]; exists {
		t.Fatal("removed subscription URL is still exposed")
	}
	api(t, h, "POST", "/api/install-token", cap["token"].(string), "", 403)
	api(t, h, "POST", "/api/install-token", owner["token"].(string), "", 200)
	api(t, h, "GET", "/downloads/checksums.sha256", "", "", 401)
	for _, path := range []string{"/api/capture-profile", "/subscription/removed"} {
		res, err := http.Get(h.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusNotFound && res.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("removed endpoint %s returned %d", path, res.StatusCode)
		}
	}
}
