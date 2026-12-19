package collector

import (
	"context"
	"crypto/subtle"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

type httpObservation struct {
	method, url string
	body        []byte
}
type Proxy struct {
	Address, Password   string
	CA                  *CA
	Observer            *Observer
	Dial                func(context.Context, string, string) (net.Conn, error)
	upstreamRoots       *x509.CertPool // Tests may trust a private upstream; production uses system roots.
	listener            net.Listener
	transparent         net.Listener
	ctx                 context.Context
	cancel              context.CancelFunc
	wg                  sync.WaitGroup
	mu                  sync.Mutex
	active              map[net.Conn]bool
	httpEvents          chan httpObservation
	tls                 tlsDiagnostics
	tlsHandshakeTimeout time.Duration // Zero uses the production ten-second bound.
}

func (p *Proxy) Start(parent context.Context) error {
	if p.CA == nil || p.Observer == nil || len(p.Password) < 16 {
		return errors.New("CA, observer and authentication required")
	}
	l, e := net.Listen("tcp", p.Address)
	if e != nil {
		return e
	}
	p.listener = l
	p.ctx, p.cancel = context.WithCancel(parent)
	p.active = map[net.Conn]bool{}
	p.httpEvents = make(chan httpObservation, 64)
	p.tls.changed = make(chan struct{}, 1)
	p.wg.Add(2)
	go func() {
		defer p.wg.Done()
		for {
			select {
			case <-p.ctx.Done():
				return
			case ev := <-p.httpEvents:
				p.Observer.HTTP(p.ctx, ev.method, ev.url, ev.body)
			}
		}
	}()
	go func() {
		defer p.wg.Done()
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			p.mu.Lock()
			if len(p.active) >= 256 {
				p.mu.Unlock()
				c.Close()
				continue
			}
			p.active[c] = true
			p.mu.Unlock()
			p.wg.Add(1)
			go func() {
				defer p.wg.Done()
				defer c.Close()
				defer func() { p.mu.Lock(); delete(p.active, c); p.mu.Unlock() }()
				p.tls.record(p.handle(p.ctx, c))
			}()
		}
	}()
	return nil
}
func (p *Proxy) Addr() net.Addr { return p.listener.Addr() }
func (p *Proxy) Close() {
	p.cancel()
	p.listener.Close()
	if p.transparent != nil {
		p.transparent.Close()
	}
	p.mu.Lock()
	for c := range p.active {
		c.Close()
	}
	p.mu.Unlock()
	p.wg.Wait()
}
func (p *Proxy) observeHTTP(ctx context.Context, method, url string, b []byte) {
	select {
	case p.httpEvents <- httpObservation{method, url, b}:
	default:
		p.cancel()
	}
}
func (p *Proxy) dial(ctx context.Context, network, target string) (net.Conn, error) {
	if p.Dial != nil {
		return p.Dial(ctx, network, target)
	}
	return (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext(ctx, network, target)
}
func (p *Proxy) tunnel(ctx context.Context, c net.Conn, target string) error {
	s, e := p.dial(ctx, "tcp", target)
	if e != nil {
		return e
	}
	defer s.Close()
	stop := context.AfterFunc(ctx, func() { c.Close(); s.Close() })
	defer stop()
	done := make(chan struct{}, 1)
	go func() {
		_, _ = io.Copy(s, c)
		if t, ok := s.(*net.TCPConn); ok {
			_ = t.CloseWrite()
		}
		done <- struct{}{}
	}()
	_, e = io.Copy(c, s)
	c.Close()
	<-done
	return e
}
func readAddr(r io.Reader) (string, error) {
	b := make([]byte, 1)
	if _, e := io.ReadFull(r, b); e != nil {
		return "", e
	}
	kind := b[0]
	var host string
	switch kind {
	case 1:
		b = make([]byte, 4)
	case 4:
		b = make([]byte, 16)
	case 3:
		if _, e := io.ReadFull(r, b); e != nil {
			return "", e
		}
		b = make([]byte, int(b[0]))
	default:
		return "", errors.New("invalid address")
	}
	if _, e := io.ReadFull(r, b); e != nil {
		return "", e
	}
	if kind == 1 || kind == 4 {
		host = net.IP(b).String()
	} else {
		host = string(b)
	}
	port := make([]byte, 2)
	if _, e := io.ReadFull(r, port); e != nil {
		return "", e
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(port)))), nil
}
func address(a *net.UDPAddr) []byte {
	b := []byte{1}
	if ip := a.IP.To4(); ip != nil {
		b = append(b, ip...)
	} else {
		b = []byte{4}
		b = append(b, a.IP.To16()...)
	}
	return binary.BigEndian.AppendUint16(b, uint16(a.Port))
}
func (p *Proxy) handle(ctx context.Context, c net.Conn) error {
	c.SetDeadline(time.Now().Add(10 * time.Second))
	h := make([]byte, 2)
	if _, e := io.ReadFull(c, h); e != nil || h[0] != 5 {
		return errors.New("invalid SOCKS")
	}
	methods := make([]byte, int(h[1]))
	if _, e := io.ReadFull(c, methods); e != nil {
		return e
	}
	auth := false
	for _, v := range methods {
		if v == 2 {
			auth = true
		}
	}
	if !auth {
		_, _ = c.Write([]byte{5, 255})
		return errors.New("SOCKS authentication required")
	}
	_, _ = c.Write([]byte{5, 2})
	if _, e := io.ReadFull(c, h); e != nil || h[0] != 1 {
		return errors.New("invalid auth")
	}
	user := make([]byte, int(h[1]))
	if _, e := io.ReadFull(c, user); e != nil {
		return e
	}
	if _, e := io.ReadFull(c, h[:1]); e != nil {
		return e
	}
	pass := make([]byte, int(h[0]))
	if _, e := io.ReadFull(c, pass); e != nil {
		return e
	}
	if string(user) != "vr" || subtle.ConstantTimeCompare(pass, []byte(p.Password)) != 1 {
		_, _ = c.Write([]byte{1, 1})
		return errors.New("SOCKS auth rejected")
	}
	_, _ = c.Write([]byte{1, 0})
	hdr := make([]byte, 3)
	if _, e := io.ReadFull(c, hdr); e != nil || hdr[0] != 5 || hdr[2] != 0 {
		return errors.New("invalid command")
	}
	target, e := readAddr(c)
	if e != nil {
		return e
	}
	c.SetDeadline(time.Time{})
	switch hdr[1] {
	case 1:
		_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		return p.tcp(ctx, c, target)
	case 3:
		return p.udp(ctx, c)
	default:
		_, _ = c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return errors.New("unsupported command")
	}
}
func (p *Proxy) udp(ctx context.Context, tcp net.Conn) error {
	localIP := tcp.LocalAddr().(*net.TCPAddr).IP
	u, e := net.ListenUDP("udp", &net.UDPAddr{IP: localIP})
	if e != nil {
		return e
	}
	defer u.Close()
	_, e = tcp.Write(append([]byte{5, 0, 0}, address(u.LocalAddr().(*net.UDPAddr))...))
	if e != nil {
		return e
	}
	done := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, tcp); u.Close(); close(done) }()
	defer func() { tcp.Close(); <-done }()
	var peer *net.UDPAddr
	flows := map[string]*net.UDPConn{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	defer func() {
		mu.Lock()
		for _, c := range flows {
			c.Close()
		}
		mu.Unlock()
		wg.Wait()
	}()
	buf := make([]byte, 65535)
	for {
		n, from, e := u.ReadFromUDP(buf)
		if e != nil {
			return e
		}
		if !from.IP.Equal(tcp.RemoteAddr().(*net.TCPAddr).IP) {
			continue
		}
		if peer == nil {
			copy := *from
			peer = &copy
		}
		if !from.IP.Equal(peer.IP) || from.Port != peer.Port || n < 7 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 {
			continue
		}
		r := &byteReader{b: buf[3:n]}
		target, e := readAddr(r)
		if e != nil {
			continue
		}
		data := r.b
		mu.Lock()
		conn := flows[target]
		if conn == nil && len(flows) < 128 {
			remote, e := net.ResolveUDPAddr("udp", target)
			if e == nil {
				conn, e = net.DialUDP("udp", nil, remote)
				if e == nil {
					flows[target] = conn
					wg.Add(1)
					go func(c *net.UDPConn, key string) {
						defer wg.Done()
						defer c.Close()
						defer func() {
							mu.Lock()
							if flows[key] == c {
								delete(flows, key)
							}
							mu.Unlock()
						}()
						reply := make([]byte, 65535)
						for {
							c.SetReadDeadline(time.Now().Add(60 * time.Second))
							n, e := c.Read(reply)
							if e != nil {
								return
							}
							remote := c.RemoteAddr().(*net.UDPAddr)
							packet := append(append([]byte{0, 0, 0}, address(remote)...), reply[:n]...)
							_, _ = u.WriteToUDP(packet, peer)
							p.Observer.UDP(reply[:n], remote, c.LocalAddr().(*net.UDPAddr), true)
						}
					}(conn, target)
				}
			}
		}
		mu.Unlock()
		if conn == nil {
			continue
		}
		if _, e = conn.Write(data); e != nil {
			continue
		}
		p.Observer.UDP(data, conn.RemoteAddr().(*net.UDPAddr), conn.LocalAddr().(*net.UDPAddr), false)
	}
}

type byteReader struct{ b []byte }

func (r *byteReader) Read(b []byte) (int, error) {
	if len(r.b) == 0 {
		return 0, io.EOF
	}
	n := copy(b, r.b)
	r.b = r.b[n:]
	return n, nil
}
func (p *Proxy) String() string { return fmt.Sprint(p.Address) }
