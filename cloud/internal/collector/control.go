package collector

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

//go:embed capture.html
var captureHTML []byte

type Options struct {
	Server, Socks, Transparent, CAPath, Advertise, Device, CaptureInterface, TestUDPTarget, AdminToken string
	DevHTTP                                                                                            bool
}
type Control struct {
	Options    Options
	Admin      string
	mu         sync.Mutex
	scanMu     sync.Mutex
	up         *Uplink
	proxy      *Proxy
	raw        *RawCapture
	redirect   *Redirect
	ca         *CA
	busy       bool
	generation uint64
	lastError  string
	ctx        context.Context
	cancel     context.CancelFunc
}

func token() string {
	b := make([]byte, 24)
	if _, e := rand.Read(b); e != nil {
		panic(e)
	}
	return hex.EncodeToString(b)
}
func NewControl(o Options) *Control {
	ctx, cancel := context.WithCancel(context.Background())
	admin := o.AdminToken
	if len(admin) != 48 {
		admin = token()
	} else if _, err := hex.DecodeString(admin); err != nil {
		admin = token()
	}
	return &Control{Options: o, Admin: admin, ctx: ctx, cancel: cancel}
}
func (c *Control) Close() { c.cancel(); c.stop() }
func (c *Control) stop() {
	c.stopSession(nil)
}
func (c *Control) stopSession(expected *Uplink) {
	c.mu.Lock()
	if expected != nil && c.up != expected {
		c.mu.Unlock()
		return
	}
	c.generation++
	redirect, r, p, u := c.redirect, c.raw, c.proxy, c.up
	c.redirect = nil
	c.raw = nil
	c.proxy = nil
	c.up = nil
	c.mu.Unlock()
	if redirect != nil {
		redirect.Close()
	}
	if r != nil {
		r.Close()
	}
	if p != nil {
		p.Close()
	}
	if u != nil {
		u.Close()
	}
}
func (c *Control) authorized(r *http.Request) bool {
	return subtle.ConstantTimeCompare([]byte(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")), []byte(c.Admin)) == 1
}
func (c *Control) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(captureHTML)
	})
	mux.HandleFunc("POST /api/login", c.login)
	mux.HandleFunc("GET /api/devices", c.devices)
	mux.HandleFunc("POST /api/devices/scan", c.scanDevices)
	mux.HandleFunc("POST /api/device", c.selectDevice)
	mux.HandleFunc("GET /api/status", c.status)
	mux.HandleFunc("POST /api/stop", func(w http.ResponseWriter, r *http.Request) {
		if !c.authorized(r) {
			http.Error(w, "denied", 401)
			return
		}
		c.stop()
		w.WriteHeader(204)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		origin := r.Header.Get("Origin")
		if origin != "" {
			u, e := url.Parse(origin)
			if e != nil || u.Host != r.Host {
				http.Error(w, "origin denied", 403)
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}
func (c *Control) login(w http.ResponseWriter, r *http.Request) {
	if !c.authorized(r) {
		http.Error(w, "denied", 401)
		return
	}
	var in struct {
		Card string `json:"card"`
	}
	if json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in) != nil || len(in.Card) > 256 {
		http.Error(w, "invalid card", 400)
		return
	}
	c.mu.Lock()
	if c.busy || c.up != nil {
		c.mu.Unlock()
		http.Error(w, "请先停止当前采集", 409)
		return
	}
	c.busy = true
	gen := c.generation
	c.mu.Unlock()
	defer func() { c.mu.Lock(); c.busy = false; c.mu.Unlock() }()
	ctx, cancel := context.WithTimeout(c.ctx, 30*time.Second)
	defer cancel()
	login, e := Authenticate(ctx, c.Options.Server, in.Card, c.Options.DevHTTP)
	if e != nil {
		http.Error(w, e.Error(), 401)
		return
	}
	up, e := Connect(c.ctx, c.Options.Server, login)
	if e != nil {
		http.Error(w, "服务器解析会话未就绪", 503)
		return
	}
	obs := &Observer{Sink: up.Feed, TargetPort: func() uint32 { return up.CapturePort.Load() }}
	c.mu.Lock()
	if c.generation != gen || c.ctx.Err() != nil {
		c.mu.Unlock()
		up.Close()
		http.Error(w, "login cancelled", 409)
		return
	}
	var raw *RawCapture
	if c.Options.Device != "" {
		raw, e = StartRawCapture(c.ctx, c.Options.CaptureInterface, c.Options.Device, obs)
		if e != nil {
			c.mu.Unlock()
			up.Close()
			http.Error(w, "旁路抓取启动失败: "+e.Error(), 500)
			return
		}
	}
	c.raw = raw
	c.up = up
	c.lastError = ""
	c.mu.Unlock()
	go func() {
		<-up.Done()
		c.mu.Lock()
		if c.up != up {
			c.mu.Unlock()
			return
		}
		c.lastError = up.Error()
		c.mu.Unlock()
		c.stopSession(up)
	}()
	c.status(w, r)
}
func (c *Control) status(w http.ResponseWriter, r *http.Request) {
	if !c.authorized(r) {
		http.Error(w, "denied", 401)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	v := map[string]any{"active": c.up != nil, "error": c.lastError, "server": c.Options.Server}
	if c.proxy != nil {
		v["tls"] = c.proxy.TLSStatus()
	}
	if c.up != nil {
		v["room"] = c.up.Login.Room
		v["room_url"] = c.up.Login.RoomURL
		v["expires_at"] = c.up.Login.Expires
		v["sent"] = c.up.Sent.Load()
		v["dropped"] = c.up.Dropped.Load()
		v["capture_port"] = c.up.CapturePort.Load()
		v["device_ip"] = c.Options.Device
		v["capture_mode"] = "passive-copy"
		v["capture_interface"] = c.Options.CaptureInterface
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

type deviceInfo struct {
	IP     string `json:"ip"`
	MAC    string `json:"mac"`
	Name   string `json:"name"`
	Source string `json:"source"`
}

func (c *Control) devices(w http.ResponseWriter, r *http.Request) {
	if !c.authorized(r) {
		http.Error(w, "denied", 401)
		return
	}
	c.mu.Lock()
	selected := c.Options.Device
	iface := c.Options.CaptureInterface
	c.mu.Unlock()
	items := discoverDevices(r.Context(), iface, selected)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"devices": items, "selected": selected})
}

func (c *Control) selectDevice(w http.ResponseWriter, r *http.Request) {
	if !c.authorized(r) {
		http.Error(w, "denied", 401)
		return
	}
	var in struct {
		IP string `json:"ip"`
	}
	if json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&in) != nil || net.ParseIP(in.IP) == nil {
		http.Error(w, "invalid device IP", 400)
		return
	}
	c.mu.Lock()
	if c.up != nil || c.busy {
		c.mu.Unlock()
		http.Error(w, "请先停止采集再切换设备", 409)
		return
	}
	c.mu.Unlock()
	if _, err := os.Stat("/etc/openwrt_release"); err == nil {
		cmd := exec.Command("uci", "set", "arena-radar-router.main.device_ip="+in.IP)
		if output, err := cmd.CombinedOutput(); err != nil {
			http.Error(w, "保存设备失败: "+strings.TrimSpace(string(output)), 500)
			return
		}
		if output, err := exec.Command("uci", "commit", "arena-radar-router").CombinedOutput(); err != nil {
			http.Error(w, "保存设备失败: "+strings.TrimSpace(string(output)), 500)
			return
		}
	}
	c.mu.Lock()
	c.Options.Device = in.IP
	c.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"device_ip": in.IP})
}
func ValidateOptions(o Options) error {
	u, e := url.Parse(o.Advertise)
	if e != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("advertise requires full HTTP URL")
	}
	if o.Device != "" && net.ParseIP(o.Device) == nil {
		return errors.New("device must be a single IP")
	}
	if o.Device != "" && strings.TrimSpace(o.CaptureInterface) == "" {
		return errors.New("capture interface required for device mode")
	}
	return nil
}
