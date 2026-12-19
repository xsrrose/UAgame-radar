package service

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func shareSecretTest(t *testing.T, value any) string {
	t.Helper()
	parsed, err := url.Parse(value.(string))
	if err != nil {
		t.Fatal("invalid share URL")
	}
	fragment, err := url.ParseQuery(parsed.Fragment)
	secret := fragment.Get("share")
	if err != nil || len(secret) != 64 || parsed.RawQuery != "" {
		t.Fatal("capture link is not a fragment-scoped share URL")
	}
	return secret
}

func exchangeShareTest(t *testing.T, h *httptest.Server, secret string) string {
	t.Helper()
	response, err := http.Post(h.URL+"/api/share/exchange", "application/json",
		strings.NewReader(`{"token":"`+secret+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		t.Fatalf("anonymous share exchange status %d", response.StatusCode)
	}
	for _, cookie := range response.Cookies() {
		if cookie.Name == "vr_session" && cookie.HttpOnly {
			return cookie.Value
		}
	}
	t.Fatal("missing read-only session cookie")
	return ""
}

func TestCaptureShareAnonymousViewAndRoomIsolation(t *testing.T) {
	s, h, _ := setup(t)
	s.cfg.UIRoot = t.TempDir()
	if err := os.WriteFile(filepath.Join(s.cfg.UIRoot, "index.html"), []byte("radar-fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(s.cfg.UIRoot, "maps"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.cfg.UIRoot, "maps", "map-fixture.bin"), []byte("map-fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(s.cfg.UIRoot, "minimap", "olnew-minimap"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.cfg.UIRoot, "minimap", "olnew-minimap", "base-fixture.webp"), []byte("map-fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	first := loginTest(t, h, "card-one", "capture")
	second := loginTest(t, h, "card-two", "capture")
	secret := shareSecretTest(t, first["room_url"])
	if first["room_url"] != first["share_url"] || first["room_url"] == second["room_url"] {
		t.Fatal("capture share isolation")
	}
	shared := exchangeShareTest(t, h, secret)
	status := api(t, h, "GET", "/api/session", shared, "", 200)
	if status["room"] != first["room"] || status["shared"] != true {
		t.Fatal("wrong shared room or role")
	}
	if _, exists := status["share_url"]; exists {
		t.Fatal("shared status exposes owner share controls")
	}
	api(t, h, "GET", "/radar", shared, "", 200)
	api(t, h, "GET", "/maps/map-fixture.bin", shared, "", 200)
	api(t, h, "GET", "/minimap/olnew-minimap/base-fixture.webp", shared, "", 200)
	api(t, h, "GET", "/radar?room="+first["room"].(string), "", "", 401)
	api(t, h, "GET", "/maps/map-fixture.bin", "", "", 401)
	api(t, h, "POST", "/api/share", shared, "", 403)
	api(t, h, "POST", "/api/install-token", shared, "", 403)
	api(t, h, "GET", "/downloads/checksums.sha256", shared, "", 401)
	_, response, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(h.URL, "http")+"/ingest",
		http.Header{"Authorization": []string{"Bearer " + shared}})
	if err == nil || response == nil || response.StatusCode != 401 {
		t.Fatal("share session could upload capture data")
	}
	response.Body.Close()
	producer := wsTest(t, h, "/ingest", first["token"].(string))
	readJSONTest(t, producer)
	viewer := wsTest(t, h, "/ws?room="+second["room"].(string), shared)
	if err := producer.WriteJSON(map[string]any{"seq": 1, "events": []any{
		map[string]any{"event": "udp_packet", "payload_base64": "YQ==", "marker": "first-room"},
	}}); err != nil {
		t.Fatal(err)
	}
	readJSONTest(t, producer)
	if readJSONTest(t, viewer)["marker"] != "first-room" {
		t.Fatal("share URL or room query crossed room boundaries")
	}
}

func TestCaptureShareStableAcrossLoginRestartAndExpiry(t *testing.T) {
	s, h, _ := setup(t)
	first := loginTest(t, h, "card-one", "capture")
	secret := shareSecretTest(t, first["room_url"])
	if loginTest(t, h, "card-one", "capture")["room_url"] != first["room_url"] {
		t.Fatal("capture login rotated a room-lifetime share")
	}
	owner := loginTest(t, h, "card-one", "viewer")
	if api(t, h, "GET", "/api/session", owner["token"].(string), "", 200)["share_url"] != first["room_url"] {
		t.Fatal("owner cannot retrieve the capture share")
	}
	cfg := s.cfg
	s.Close()
	again, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(again.Handler())
	defer server.Close()
	defer again.Close()
	if loginTest(t, server, "card-one", "capture")["room_url"] != first["room_url"] {
		t.Fatal("restart rotated the share link")
	}
	shared := exchangeShareTest(t, server, secret)
	viewer := wsTest(t, server, "/ws", shared)
	again.mu.Lock()
	again.rooms[first["room"].(string)].Expires = time.Now().Add(-time.Second)
	again.mu.Unlock()
	api(t, server, "POST", "/api/share/exchange", "", `{"token":"`+secret+`"}`, 401)
	api(t, server, "GET", "/api/session", shared, "", 401)
	viewer.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := viewer.ReadMessage(); err == nil {
		t.Fatal("expired room left anonymous viewer connected")
	}
}

func TestCaptureShareRevocationStaysDisabledAndRotation(t *testing.T) {
	_, h, _ := setup(t)
	capture := loginTest(t, h, "card-one", "capture")
	secret := shareSecretTest(t, capture["room_url"])
	shared := exchangeShareTest(t, h, secret)
	owner := loginTest(t, h, "card-one", "viewer")
	api(t, h, "DELETE", "/api/share", owner["token"].(string), "", 200)
	api(t, h, "POST", "/api/share/exchange", "", `{"token":"`+secret+`"}`, 401)
	api(t, h, "GET", "/api/session", shared, "", 401)
	relogin := loginTest(t, h, "card-one", "capture")
	if relogin["share_url"] != "" || strings.Contains(relogin["room_url"].(string), "#share=") {
		t.Fatal("capture login silently re-enabled sharing")
	}
	rotated := api(t, h, "POST", "/api/share", owner["token"].(string), "", 200)
	newSecret := shareSecretTest(t, rotated["url"])
	if newSecret == secret {
		t.Fatal("share rotation reused secret")
	}
	exchangeShareTest(t, h, newSecret)
	if loginTest(t, h, "card-one", "capture")["room_url"] != rotated["url"] {
		t.Fatal("capture did not adopt owner-created link")
	}
}

func TestLegacyShareSurvivesCaptureMigrationUntilRotation(t *testing.T) {
	s, h, _ := setup(t)
	owner := loginTest(t, h, "card-one", "viewer")
	legacy := strings.Repeat("a", 64)
	s.mu.Lock()
	rm := s.rooms[owner["room"].(string)]
	rm.ShareHash = hash(legacy)
	s.mu.Unlock()
	oldSession := exchangeShareTest(t, h, legacy)
	capture := loginTest(t, h, "card-one", "capture")
	current := shareSecretTest(t, capture["room_url"])
	exchangeShareTest(t, h, legacy)
	exchangeShareTest(t, h, current)
	api(t, h, "GET", "/api/session", oldSession, "", 200)
	api(t, h, "POST", "/api/share", owner["token"].(string), "", 200)
	api(t, h, "POST", "/api/share/exchange", "", `{"token":"`+legacy+`"}`, 401)
	api(t, h, "POST", "/api/share/exchange", "", `{"token":"`+current+`"}`, 401)
	api(t, h, "GET", "/api/session", oldSession, "", 401)
}

func TestSharePersistenceFailureDoesNotChangeActiveLink(t *testing.T) {
	s, h, _ := setup(t)
	capture := loginTest(t, h, "card-one", "capture")
	secret := shareSecretTest(t, capture["room_url"])
	owner := loginTest(t, h, "card-one", "viewer")
	// A directory at the atomic-replacement path forces a portable write error.
	if err := os.Mkdir(s.cfg.StatePath+".tmp", 0700); err != nil {
		t.Fatal(err)
	}
	api(t, h, "DELETE", "/api/share", owner["token"].(string), "", 503)
	exchangeShareTest(t, h, secret)
	raw, err := os.ReadFile(s.cfg.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	var saved []persistedRoom
	if json.Unmarshal(raw, &saved) != nil || len(saved) != 1 || saved[0].ShareDisabled {
		t.Fatal("failed save changed persisted share state")
	}
}

func TestLegacyClosedShareRequiresExplicitEnable(t *testing.T) {
	s, h, _ := setup(t)
	owner := loginTest(t, h, "card-one", "viewer")
	s.mu.Lock()
	rm := s.rooms[owner["room"].(string)]
	rm.SharePolicyVersion = 0
	if err := s.saveLocked(); err != nil {
		s.mu.Unlock()
		t.Fatal(err)
	}
	s.mu.Unlock()
	cfg := s.cfg
	s.Close()
	again, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(again.Handler())
	defer server.Close()
	defer again.Close()
	capture := loginTest(t, server, "card-one", "capture")
	if capture["share_url"] != "" {
		t.Fatal("migration silently opened a legacy closed room")
	}
	newOwner := loginTest(t, server, "card-one", "viewer")
	share := api(t, server, "POST", "/api/share", newOwner["token"].(string), "", 200)
	if loginTest(t, server, "card-one", "capture")["room_url"] != share["url"] {
		t.Fatal("explicit owner sharing did not enable the capture link")
	}
}

func TestCaptureLoginPersistenceFailureLeavesNoUnpublishedShare(t *testing.T) {
	s, h, _ := setup(t)
	owner := loginTest(t, h, "card-one", "viewer")
	if err := os.Mkdir(s.cfg.StatePath+".tmp", 0700); err != nil {
		t.Fatal(err)
	}
	api(t, h, "POST", "/api/login", "", `{"card":"card-one","role":"capture"}`, 503)
	status := api(t, h, "GET", "/api/session", owner["token"].(string), "", 200)
	if status["share_url"] != "" {
		t.Fatal("failed login published an unpersisted share")
	}
	api(t, h, "POST", "/api/login", "", `{"card":"card-two","role":"capture"}`, 503)
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.rooms) != 1 {
		t.Fatal("failed login left a new room")
	}
}
