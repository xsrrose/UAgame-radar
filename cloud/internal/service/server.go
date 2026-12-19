package service

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/gorilla/websocket"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type Config struct {
	PublicURL, StatePath, WebRoot, UIRoot string
	DistRoot, InstallScript               string
	Provider                              Provider
	Factory                               Factory
	AllowHTTP                             bool
	MaxRooms                              int
	RecordingDir                          string
	RecordingMaxBytes                     int64
	AnonymousAccess                       bool
}
type persistedRoom struct {
	ID                 string    `json:"id"`
	LicenseID          string    `json:"license_id"`
	Expires            time.Time `json:"expires_at"`
	ShareHash          string    `json:"share_hash,omitempty"`
	ShareToken         string    `json:"share_token,omitempty"`
	LegacyShareHash    string    `json:"legacy_share_hash,omitempty"`
	ShareDisabled      bool      `json:"share_disabled,omitempty"`
	SharePolicyVersion int       `json:"share_policy_version,omitempty"`
}
type room struct {
	persistedRoom
	decoder        Decoder
	producer       *websocket.Conn
	viewers        map[*websocket.Conn]chan []byte
	latest         []byte
	lastData       time.Time
	generation     uint64
	starting       bool
	installToken   string
	installExpires time.Time
	capturePort    int
}
type session struct {
	Room, Role, Card string
	Anonymous        bool
	Share            bool
	Expires          time.Time
	ShareHash        string
}
type Service struct {
	cfg        Config
	mu         sync.Mutex
	rooms      map[string]*room
	sessions   map[string]session
	cancel     context.CancelFunc
	ctx        context.Context
	loginHits  map[string][]time.Time
	recordings *recordingStore
}

func New(cfg Config) (*Service, error) {
	if cfg.Provider == nil || cfg.Factory == nil {
		return nil, errors.New("provider and decoder required")
	}
	u, e := url.Parse(cfg.PublicURL)
	if e != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Path != "" && u.Path != "/" || u.Scheme != "https" && !(cfg.AllowHTTP && u.Scheme == "http") {
		return nil, errors.New("public URL must be HTTPS (HTTP only with explicit development flag)")
	}
	if cfg.MaxRooms <= 0 {
		cfg.MaxRooms = 32
	}
	cfg.PublicURL = strings.TrimRight(cfg.PublicURL, "/")
	ctx, cancel := context.WithCancel(context.Background())
	s := &Service{cfg: cfg, ctx: ctx, cancel: cancel, rooms: map[string]*room{}, sessions: map[string]session{}, loginHits: map[string][]time.Time{}}
	if cfg.StatePath != "" {
		b, e := os.ReadFile(cfg.StatePath)
		if e == nil {
			var rows []persistedRoom
			if e = json.Unmarshal(b, &rows); e != nil {
				cancel()
				return nil, e
			}
			for _, r := range rows {
				if r.Expires.After(time.Now()) {
					// Old empty hashes may represent an explicitly revoked link.
					// Require the owner to enable sharing rather than reopen it.
					if r.SharePolicyVersion == 0 && r.ShareHash == "" {
						r.ShareDisabled = true
					}
					r.SharePolicyVersion = 1
					s.rooms[r.ID] = &room{persistedRoom: r, viewers: map[*websocket.Conn]chan []byte{}}
				}
			}
		} else if !os.IsNotExist(e) {
			cancel()
			return nil, e
		}
	}
	s.recordings, e = newRecordingStore(cfg.RecordingDir, cfg.RecordingMaxBytes)
	if e != nil {
		cancel()
		return nil, e
	}
	go s.sweep()
	return s, nil
}
func (s *Service) saveLocked() error {
	if s.cfg.StatePath == "" {
		return nil
	}
	rows := []persistedRoom{}
	for _, r := range s.rooms {
		rows = append(rows, r.persistedRoom)
	}
	b, _ := json.Marshal(rows)
	if e := os.MkdirAll(filepath.Dir(s.cfg.StatePath), 0700); e != nil {
		return e
	}
	tmp := s.cfg.StatePath + ".tmp"
	if e := os.WriteFile(tmp, b, 0600); e != nil {
		return e
	}
	return os.Rename(tmp, s.cfg.StatePath)
}
func (s *Service) Close() {
	s.cancel()
	s.mu.Lock()
	for _, r := range s.rooms {
		s.stopLocked(r)
	}
	s.mu.Unlock()
	s.recordings.close()
}
func (s *Service) stopLocked(r *room) {
	r.generation++
	if r.producer != nil {
		r.producer.Close()
		r.producer = nil
	}
	for c := range r.viewers {
		c.Close()
	}
	if r.decoder != nil {
		d := r.decoder
		r.decoder = nil
		go d.Close()
	}
	r.latest = nil
	r.capturePort = 0
}
func (s *Service) sweep() {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case now := <-t.C:
			s.mu.Lock()
			dirty := false
			for id, r := range s.rooms {
				if !r.Expires.After(now) {
					s.stopLocked(r)
					delete(s.rooms, id)
					dirty = true
				} else if !r.lastData.IsZero() && now.Sub(r.lastData) > 3*time.Second {
					r.lastData = time.Time{}
					s.broadcastLocked(r, []byte(`{"coords":"map","players":[],"worldObjects":[],"status":"WAITING_DATA"}`))
				}
			}
			for token, ss := range s.sessions {
				if !ss.Expires.After(now) || s.rooms[ss.Room] == nil {
					delete(s.sessions, token)
				}
			}
			for ip, hits := range s.loginHits {
				if len(hits) == 0 || now.Sub(hits[len(hits)-1]) > time.Minute {
					delete(s.loginHits, ip)
				}
			}
			if dirty {
				_ = s.saveLocked()
			}
			s.mu.Unlock()
		}
	}
}
func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/login", s.login)
	mux.HandleFunc("GET /api/session", s.status)
	mux.HandleFunc("GET /api/config", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]bool{"anonymous_access": s.cfg.AnonymousAccess})
	})
	mux.HandleFunc("GET /api/recordings", s.listRecordings)
	mux.HandleFunc("GET /api/recordings/{id}/frames", s.downloadRecording)
	mux.HandleFunc("POST /api/logout", s.logout)
	mux.HandleFunc("POST /api/share", s.share)
	mux.HandleFunc("DELETE /api/share", s.share)
	mux.HandleFunc("POST /api/share/exchange", s.exchange)
	mux.HandleFunc("GET /ws", s.watch)
	mux.HandleFunc("GET /ingest", s.ingest)
	mux.HandleFunc("POST /api/install-token", s.installToken)
	mux.HandleFunc("GET /api/distribution-status", s.distributionStatus)
	mux.HandleFunc("GET /install/router.sh", s.installScript)
	mux.HandleFunc("GET /install/windows.ps1", s.windowsInstallScript)
	mux.HandleFunc("GET /downloads/{file}", s.download)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, map[string]bool{"ok": true}) })
	mux.HandleFunc("GET /", s.page)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		if !s.sameOrigin(r) {
			http.Error(w, "origin denied", 403)
			return
		}
		mux.ServeHTTP(w, r)
	})
}
func (s *Service) sameOrigin(r *http.Request) bool {
	o := r.Header.Get("Origin")
	return o == "" || o == s.cfg.PublicURL
}
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func body(r *http.Request, v any) error {
	d := json.NewDecoder(io.LimitReader(r.Body, 16385))
	d.DisallowUnknownFields()
	return d.Decode(v)
}
func (s *Service) auth(r *http.Request) (session, bool) {
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if token == "" {
		if c, e := r.Cookie("vr_session"); e == nil {
			token = c.Value
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ss, ok := s.sessions[hash(token)]
	room := s.rooms[ss.Room]
	if !ok || ss.Anonymous && !s.cfg.AnonymousAccess || room == nil || !ss.Expires.After(time.Now()) || !room.Expires.After(time.Now()) || ss.Share && !room.acceptsShareHash(ss.ShareHash) {
		return session{}, false
	}
	return ss, true
}
func (s *Service) cookie(w http.ResponseWriter, token string, expiry time.Time) {
	http.SetCookie(w, &http.Cookie{Name: "vr_session", Value: token, Path: "/", HttpOnly: true, Secure: !s.cfg.AllowHTTP, SameSite: http.SameSiteStrictMode, Expires: expiry})
}
func (s *Service) login(w http.ResponseWriter, r *http.Request) {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	if addr := net.ParseIP(ip); addr != nil && addr.IsLoopback() {
		if forwarded := net.ParseIP(r.Header.Get("X-Real-IP")); forwarded != nil {
			ip = forwarded.String()
		}
	}
	s.mu.Lock()
	now := time.Now()
	hits := s.loginHits[ip]
	fresh := hits[:0]
	for _, t := range hits {
		if now.Sub(t) < time.Minute {
			fresh = append(fresh, t)
		}
	}
	if len(fresh) >= 20 || len(s.loginHits) >= 10000 {
		s.mu.Unlock()
		http.Error(w, "rate limited", 429)
		return
	}
	s.loginHits[ip] = append(fresh, now)
	s.mu.Unlock()
	var in struct {
		Card string `json:"card"`
		Role string `json:"role"`
	}
	if body(r, &in) != nil {
		http.Error(w, "invalid login", 400)
		return
	}
	in.Card = strings.TrimSpace(in.Card)
	if len(in.Card) < 4 || len(in.Card) > 256 || (in.Role != "capture" && in.Role != "viewer") {
		http.Error(w, "invalid login", 400)
		return
	}
	var l License
	if s.cfg.AnonymousAccess {
		// The anonymous room code is a high-entropy bearer secret generated by
		// the browser. Sharing that code intentionally joins the same room.
		l = License{ID: hash(in.Card)[:24], Expires: time.Now().AddDate(10, 0, 0)}
	} else {
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		var e error
		l, e = s.cfg.Provider.Verify(ctx, in.Card)
		if e != nil {
			status, response := PublicLoginError(e)
			log.Printf("card verification failed: %s", response.Code)
			writeJSON(w, status, response)
			return
		}
		if l.ID == "" || l.Disabled || !l.Expires.After(time.Now()) {
			http.Error(w, "卡密无效或已到期", 401)
			return
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var rm *room
	if len(s.sessions) >= 10000 {
		http.Error(w, "session capacity reached", 503)
		return
	}
	for _, v := range s.rooms {
		if v.LicenseID == l.ID && v.Expires.After(now) {
			rm = v
			break
		}
	}
	createdRoom := rm == nil
	if rm == nil {
		if len(s.rooms) >= s.cfg.MaxRooms {
			http.Error(w, "room capacity reached", 503)
			return
		}
		id := randomToken()[:20]
		rm = &room{persistedRoom: persistedRoom{ID: id, LicenseID: l.ID, Expires: l.Expires, SharePolicyVersion: 1}, viewers: map[*websocket.Conn]chan []byte{}}
		s.rooms[id] = rm
	}
	previous := rm.persistedRoom
	rm.Expires = l.Expires
	if in.Role == "capture" {
		rm.ensureShareToken()
	}
	if e := s.saveLocked(); e != nil {
		if createdRoom {
			delete(s.rooms, rm.ID)
		} else {
			rm.persistedRoom = previous
		}
		http.Error(w, "persistence failed", 503)
		return
	}
	token := randomToken()
	s.sessions[hash(token)] = session{Room: rm.ID, Role: in.Role, Card: in.Card, Anonymous: s.cfg.AnonymousAccess, Expires: l.Expires}
	if in.Role == "viewer" {
		s.cookie(w, token, l.Expires)
	}
	roomURL := s.cfg.PublicURL + "/?room=" + rm.ID
	shareURL := s.shareURL(rm)
	if in.Role == "capture" && shareURL != "" {
		roomURL = shareURL
	}
	writeJSON(w, 200, map[string]any{"token": token, "room": rm.ID, "expires_at": l.Expires, "room_url": roomURL, "share_url": shareURL, "ingest_url": strings.Replace(s.cfg.PublicURL, "http", "ws", 1) + "/ingest"})
}
func (s *Service) status(w http.ResponseWriter, r *http.Request) {
	ss, ok := s.auth(r)
	if !ok {
		http.Error(w, "unauthorized", 401)
		return
	}
	if !ss.Share && !ss.Anonymous {
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		l, e := s.cfg.Provider.Verify(ctx, ss.Card)
		if e != nil && !errors.Is(e, ErrRejected) {
			log.Printf("card status verification failed: %v", e)
			http.Error(w, "verification unavailable", 503)
			return
		}
		s.mu.Lock()
		rm := s.rooms[ss.Room]
		rejected := errors.Is(e, ErrRejected) || l.ID == "" || l.Disabled || !l.Expires.After(time.Now()) || rm != nil && rm.LicenseID != l.ID
		if rejected {
			if rm := s.rooms[ss.Room]; rm != nil {
				s.stopLocked(rm)
				delete(s.rooms, rm.ID)
				_ = s.saveLocked()
			}
			s.mu.Unlock()
			http.Error(w, "license rejected", 401)
			return
		}
		if rm != nil && !rm.Expires.Equal(l.Expires) {
			rm.Expires = l.Expires
			_ = s.saveLocked()
		}
		s.mu.Unlock()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rm := s.rooms[ss.Room]
	if rm == nil {
		http.Error(w, "expired", 401)
		return
	}
	cardHint := "分享访问"
	if !ss.Share {
		cardHint = "****"
		cardRunes := []rune(ss.Card)
		if len(cardRunes) >= 4 {
			cardHint += string(cardRunes[len(cardRunes)-4:])
		}
	}
	result := map[string]any{"room": rm.ID, "expires_at": rm.Expires, "capture_online": rm.producer != nil, "shared": ss.Share, "anonymous": ss.Anonymous, "room_url": s.cfg.PublicURL + "/?room=" + rm.ID, "card_hint": cardHint}
	if !ss.Share {
		result["share_url"] = s.shareURL(rm)
	}
	writeJSON(w, 200, result)
}
func (s *Service) logout(w http.ResponseWriter, r *http.Request) {
	if c, e := r.Cookie("vr_session"); e == nil {
		s.mu.Lock()
		delete(s.sessions, hash(c.Value))
		s.mu.Unlock()
	}
	s.cookie(w, "", time.Unix(1, 0))
	w.WriteHeader(204)
}
func (s *Service) share(w http.ResponseWriter, r *http.Request) {
	ss, ok := s.auth(r)
	if !ok || ss.Share || ss.Role != "viewer" {
		http.Error(w, "owner login required", 403)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rm := s.rooms[ss.Room]
	if rm == nil {
		http.Error(w, "expired", 401)
		return
	}
	token := ""
	previous := rm.persistedRoom
	rm.ShareHash = ""
	rm.ShareToken = ""
	rm.LegacyShareHash = ""
	rm.ShareDisabled = r.Method != "POST"
	rm.SharePolicyVersion = 1
	if r.Method == "POST" {
		token = randomToken()
		rm.ShareHash = hash(token)
		rm.ShareToken = token
	}
	if e := s.saveLocked(); e != nil {
		rm.persistedRoom = previous
		http.Error(w, "persistence failed", 503)
		return
	}
	for key, v := range s.sessions {
		if v.Room == rm.ID && v.Share {
			delete(s.sessions, key)
		}
	}
	for conn := range rm.viewers {
		conn.Close()
	}
	writeJSON(w, 200, map[string]any{"url": s.cfg.PublicURL + "/#share=" + token, "expires_at": rm.Expires, "enabled": token != ""})
}
func (s *Service) exchange(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Token string `json:"token"`
	}
	if body(r, &in) != nil || len(in.Token) != 64 {
		http.Error(w, "invalid share", 401)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	shareHash := hash(in.Token)
	for _, rm := range s.rooms {
		if rm.acceptsShareHash(shareHash) && rm.Expires.After(time.Now()) {
			if len(s.sessions) >= 10000 {
				http.Error(w, "session capacity reached", 503)
				return
			}
			token := randomToken()
			s.sessions[hash(token)] = session{Room: rm.ID, Role: "viewer", Share: true, ShareHash: shareHash, Expires: rm.Expires}
			s.cookie(w, token, rm.Expires)
			writeJSON(w, 200, map[string]string{"room": rm.ID})
			return
		}
	}
	http.Error(w, "分享链接已失效", 401)
}
func (s *Service) page(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/radar" || strings.HasPrefix(r.URL.Path, "/js/") || strings.HasPrefix(r.URL.Path, "/css/") || strings.HasPrefix(r.URL.Path, "/maps/") || strings.HasPrefix(r.URL.Path, "/minimap/") || strings.HasPrefix(r.URL.Path, "/img/") || strings.HasPrefix(r.URL.Path, "/fonts/") || r.URL.Path == "/favicon.ico" || r.URL.Path == "/cloud-live-bridge.js" {
		ss, ok := s.auth(r)
		if !ok || ss.Role != "viewer" {
			http.Error(w, "login required", 401)
			return
		}
		if r.URL.Path == "/radar" {
			http.ServeFile(w, r, filepath.Join(s.cfg.UIRoot, "index.html"))
			return
		}
		http.FileServer(http.Dir(s.cfg.UIRoot)).ServeHTTP(w, r)
		return
	}
	if r.URL.Path == "/cloud-session.js" || r.URL.Path == "/portal.js" || r.URL.Path == "/portal.css" {
		http.ServeFile(w, r, filepath.Join(s.cfg.WebRoot, filepath.Base(r.URL.Path)))
		return
	}
	if r.URL.Path == "/" {
		http.ServeFile(w, r, filepath.Join(s.cfg.WebRoot, "index.html"))
		return
	}
	http.NotFound(w, r)
}
func (s *Service) broadcastLocked(r *room, b []byte) {
	r.latest = append([]byte(nil), b...)
	for _, q := range r.viewers {
		select {
		case q <- b:
		default:
			select {
			case <-q:
			default:
			}
			select {
			case q <- b:
			default:
			}
		}
	}
}
func (s *Service) watch(w http.ResponseWriter, r *http.Request) {
	ss, ok := s.auth(r)
	if !ok || ss.Role != "viewer" {
		http.Error(w, "unauthorized", 401)
		return
	}
	up := websocket.Upgrader{CheckOrigin: s.sameOrigin}
	c, e := up.Upgrade(w, r, nil)
	if e != nil {
		return
	}
	defer c.Close()
	c.SetReadLimit(1024)
	s.mu.Lock()
	rm := s.rooms[ss.Room]
	if rm == nil {
		s.mu.Unlock()
		return
	}
	if len(rm.viewers) >= 20 {
		s.mu.Unlock()
		return
	}
	q := make(chan []byte, 1)
	rm.viewers[c] = q
	if rm.latest != nil {
		q <- rm.latest
	}
	s.mu.Unlock()
	defer func() { s.mu.Lock(); delete(rm.viewers, c); s.mu.Unlock() }()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			if _, _, e := c.ReadMessage(); e != nil {
				return
			}
		}
	}()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-done:
			return
		case <-s.ctx.Done():
			return
		case <-tick.C:
			if _, ok := s.auth(r); !ok {
				return
			}
			c.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if e := c.WriteControl(websocket.PingMessage, nil, time.Now().Add(5*time.Second)); e != nil {
				return
			}
		case b := <-q:
			c.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if c.WriteMessage(websocket.TextMessage, b) != nil {
				return
			}
		}
	}
}

type Envelope struct {
	Seq    uint64            `json:"seq"`
	Events []json.RawMessage `json:"events"`
}

func validateBatch(b []byte, last uint64) (Envelope, error) {
	var env Envelope
	if len(b) > 1<<20 || json.Unmarshal(b, &env) != nil || env.Seq != last+1 || len(env.Events) == 0 || len(env.Events) > 128 {
		return env, errors.New("invalid batch")
	}
	for _, raw := range env.Events {
		var x struct {
			Event   string `json:"event"`
			URL     string `json:"url"`
			Payload string `json:"payload_base64"`
			Frame   string `json:"frame_base64"`
		}
		if json.Unmarshal(raw, &x) != nil {
			return env, errors.New("invalid record")
		}
		switch x.Event {
		case "pcap_frame":
			if len(x.Frame) == 0 || len(x.Frame) > 90000 {
				return env, errors.New("frame too large")
			}
		case "udp_packet":
			if len(x.Payload) > 88000 {
				return env, errors.New("packet too large")
			}
		case "http_request", "http_response":
			u, e := url.Parse(x.URL)
			if e != nil || !strings.HasPrefix(u.Path, "/core-game/v1/") {
				return env, errors.New("HTTP scope denied")
			}
		default:
			return env, errors.New("unsupported event")
		}
	}
	return env, nil
}
func (s *Service) ingest(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		http.Error(w, "bearer required", 401)
		return
	}
	ss, ok := s.auth(r)
	if !ok || ss.Role != "capture" {
		http.Error(w, "unauthorized", 401)
		return
	}
	s.mu.Lock()
	rm := s.rooms[ss.Room]
	if rm == nil || rm.producer != nil || rm.starting {
		s.mu.Unlock()
		http.Error(w, "capture already active", 409)
		return
	}
	rm.starting = true
	rm.generation++
	gen := rm.generation
	s.mu.Unlock()
	recording := s.recordings.start(rm.LicenseID, rm.ID)
	defer recording.close()
	decoder, e := s.cfg.Factory(s.ctx, func(b []byte) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.rooms[rm.ID] == rm && rm.generation == gen {
			var metadata struct {
				CapturePort int `json:"_capture_udp_port"`
			}
			if json.Unmarshal(b, &metadata) == nil && metadata.CapturePort > 0 && metadata.CapturePort < 65536 {
				rm.capturePort = metadata.CapturePort
			}
			recording.submit("frames", b)
			s.broadcastLocked(rm, b)
		}
	})
	if e != nil {
		s.mu.Lock()
		rm.starting = false
		s.mu.Unlock()
		http.Error(w, "decoder unavailable", 503)
		return
	}
	s.mu.Lock()
	if s.rooms[rm.ID] != rm || !rm.Expires.After(time.Now()) {
		rm.starting = false
		s.mu.Unlock()
		decoder.Close()
		http.Error(w, "expired", 401)
		return
	}
	s.mu.Unlock()
	up := websocket.Upgrader{CheckOrigin: s.sameOrigin}
	c, e := up.Upgrade(w, r, nil)
	if e != nil {
		decoder.Close()
		s.mu.Lock()
		rm.starting = false
		s.mu.Unlock()
		return
	}
	s.mu.Lock()
	if s.rooms[rm.ID] != rm || rm.generation != gen || !rm.Expires.After(time.Now()) {
		rm.starting = false
		s.mu.Unlock()
		c.Close()
		decoder.Close()
		return
	}
	rm.decoder = decoder
	rm.producer = c
	rm.starting = false
	s.mu.Unlock()
	defer func() {
		c.Close()
		decoder.Close()
		s.mu.Lock()
		if rm.generation == gen {
			rm.generation++
			rm.producer = nil
			rm.decoder = nil
			s.broadcastLocked(rm, []byte(`{"coords":"map","players":[],"worldObjects":[],"status":"WAITING_CAPTURE"}`))
		}
		s.mu.Unlock()
	}()
	c.SetReadLimit(1 << 20)
	_ = c.WriteJSON(map[string]any{"ready": true, "room": rm.ID})
	var seq uint64
	for {
		c.SetReadDeadline(time.Now().Add(35 * time.Second))
		_, b, e := c.ReadMessage()
		if e != nil {
			return
		}
		if _, ok := s.auth(r); !ok {
			return
		}
		var ping struct {
			Ping bool `json:"ping"`
		}
		if json.Unmarshal(b, &ping) == nil && ping.Ping {
			c.SetWriteDeadline(time.Now().Add(5 * time.Second))
			reply := map[string]any{"pong": true}
			s.mu.Lock()
			if rm.capturePort > 0 {
				reply["capture_port"] = rm.capturePort
			}
			s.mu.Unlock()
			if c.WriteJSON(reply) != nil {
				return
			}
			continue
		}
		env, e := validateBatch(b, seq)
		if e != nil {
			return
		}
		if e = decoder.Feed(b); e != nil {
			return
		}
		recording.submit("events", b)
		seq = env.Seq
		s.mu.Lock()
		rm.lastData = time.Now()
		s.mu.Unlock()
		c.SetWriteDeadline(time.Now().Add(5 * time.Second))
		reply := map[string]any{"ack": seq}
		s.mu.Lock()
		if rm.capturePort > 0 {
			reply["capture_port"] = rm.capturePort
		}
		s.mu.Unlock()
		if c.WriteJSON(reply) != nil {
			return
		}
	}
}
