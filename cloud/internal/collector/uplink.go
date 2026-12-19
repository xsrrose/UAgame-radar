package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/gorilla/websocket"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
)

type Login struct {
	Token     string    `json:"token"`
	Room      string    `json:"room"`
	Expires   time.Time `json:"expires_at"`
	RoomURL   string    `json:"room_url"`
	IngestURL string    `json:"ingest_url"`
}
type Uplink struct {
	Login       Login
	Server      string
	events      chan json.RawMessage
	queuedBytes atomic.Int64
	cancel      context.CancelFunc
	done        chan struct{}
	Dropped     atomic.Uint64
	Sent        atomic.Uint64
	CapturePort atomic.Uint32
	HTTP        *http.Client
	err         atomic.Value
}

func Authenticate(ctx context.Context, server, card string, dev bool) (Login, error) {
	var out Login
	u, e := url.Parse(server)
	if e != nil || u.Host == "" || u.User != nil || u.Scheme != "https" && !(dev && u.Scheme == "http") {
		return out, errors.New("server requires HTTPS")
	}
	raw, _ := json.Marshal(map[string]string{"card": card, "role": "capture"})
	req, e := http.NewRequestWithContext(ctx, "POST", strings.TrimRight(server, "/")+"/api/login", bytes.NewReader(raw))
	if e != nil {
		return out, e
	}
	req.Header.Set("Content-Type", "application/json")
	res, e := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if e != nil {
		return out, e
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return out, errors.New("卡密登录失败")
	}
	e = json.NewDecoder(res.Body).Decode(&out)
	if e != nil || out.Token == "" || !out.Expires.After(time.Now()) {
		return out, errors.New("invalid login response")
	}
	return out, nil
}
func Connect(parent context.Context, server string, login Login) (*Uplink, error) {
	return connect(parent, server, login, 5*time.Second)
}

func connect(parent context.Context, server string, login Login, heartbeat time.Duration) (*Uplink, error) {
	ctx, cancel := context.WithCancel(parent)
	endpoint := strings.Replace(strings.TrimRight(server, "/"), "http", "ws", 1) + "/ingest"
	c, _, e := (&websocket.Dialer{HandshakeTimeout: 25 * time.Second}).DialContext(ctx, endpoint, http.Header{"Authorization": []string{"Bearer " + login.Token}})
	if e != nil {
		cancel()
		return nil, e
	}
	c.SetReadLimit(8192)
	c.SetReadDeadline(time.Now().Add(25 * time.Second))
	var ready struct {
		Ready bool   `json:"ready"`
		Room  string `json:"room"`
	}
	if c.ReadJSON(&ready) != nil || !ready.Ready || ready.Room != login.Room {
		cancel()
		c.Close()
		return nil, errors.New("server capture not ready")
	}
	up := &Uplink{Login: login, Server: server, events: make(chan json.RawMessage, 4096), cancel: cancel, done: make(chan struct{}), HTTP: &http.Client{Timeout: 8 * time.Second}}
	go func() {
		defer close(up.done)
		defer cancel()
		defer c.Close()
		tick := time.NewTicker(heartbeat)
		defer tick.Stop()
		expiry := time.NewTimer(time.Until(login.Expires))
		defer expiry.Stop()
		var seq uint64
		authorization := make(chan string, 1)
		checkingAuthorization := false
		stop := context.AfterFunc(ctx, func() { c.Close() })
		defer stop()
		send := func(v any) error {
			c.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if e := c.WriteJSON(v); e != nil {
				return e
			}
			c.SetReadDeadline(time.Now().Add(10 * time.Second))
			var reply struct {
				Ack         uint64 `json:"ack"`
				Pong        bool   `json:"pong"`
				CapturePort int    `json:"capture_port"`
			}
			if e := c.ReadJSON(&reply); e != nil {
				return e
			}
			if reply.CapturePort > 0 && reply.CapturePort < 65536 {
				up.CapturePort.Store(uint32(reply.CapturePort))
			}
			if !reply.Pong && reply.Ack != seq {
				return errors.New("ACK sequence mismatch")
			}
			return nil
		}
		for {
			select {
			case <-ctx.Done():
				return
			case <-expiry.C:
				up.err.Store("卡密已到期")
				return
			case failure := <-authorization:
				checkingAuthorization = false
				if failure != "" {
					up.err.Store(failure)
					return
				}
			case <-tick.C:
				if !checkingAuthorization {
					checkingAuthorization = true
					// HTTP verification must not block ordered WebSocket uploads.
					go func() {
						failure := ""
						req, _ := http.NewRequestWithContext(ctx, "GET", strings.TrimRight(server, "/")+"/api/session", nil)
						req.Header.Set("Authorization", "Bearer "+login.Token)
						res, err := up.HTTP.Do(req)
						if err != nil {
							failure = "授权连接中断"
						} else {
							res.Body.Close()
							if res.StatusCode != http.StatusOK {
								failure = "卡密已失效"
							}
						}
						select {
						case authorization <- failure:
						case <-ctx.Done():
						}
					}()
				}
				if e = send(map[string]bool{"ping": true}); e != nil {
					up.err.Store("上传连接中断")
					return
				}
			case event := <-up.events:
				up.queuedBytes.Add(-int64(len(event)))
				batch := []json.RawMessage{event}
				size := len(event)
			drain:
				for len(batch) < 64 && size < 400000 {
					select {
					case next := <-up.events:
						up.queuedBytes.Add(-int64(len(next)))
						size += len(next)
						batch = append(batch, next)
					default:
						break drain
					}
				}
				seq++
				if e := send(map[string]any{"seq": seq, "events": batch}); e != nil {
					up.err.Store("上传连接中断")
					return
				}
				up.Sent.Add(uint64(len(batch)))
			}
		}
	}()
	return up, nil
}
func (u *Uplink) Feed(v map[string]any) error {
	select {
	case <-u.done:
		return errors.New("uplink stopped")
	default:
	}
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(b) > 256<<10 {
		u.err.Store("单条采集事件过大")
		u.cancel()
		return errors.New("event too large")
	}
	if u.queuedBytes.Add(int64(len(b))) > 8<<20 {
		u.queuedBytes.Add(-int64(len(b)))
		return u.overflow(v)
	}
	select {
	case u.events <- b:
		return nil
	default:
		u.queuedBytes.Add(-int64(len(b)))
		return u.overflow(v)
	}
}
func (u *Uplink) overflow(v map[string]any) error {
	u.Dropped.Add(1)
	if v["event"] != "udp_packet" {
		u.err.Store("关键 HTTP 队列已满，采集停止")
		u.cancel()
	}
	return errors.New("capture queue full")
}
func (u *Uplink) Close()                { u.cancel(); <-u.done }
func (u *Uplink) Done() <-chan struct{} { return u.done }
func (u *Uplink) Error() string {
	if v := u.err.Load(); v != nil {
		return v.(string)
	}
	return ""
}
