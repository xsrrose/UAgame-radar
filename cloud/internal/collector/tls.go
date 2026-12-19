package collector

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type CA struct {
	Cert  *x509.Certificate
	Key   *ecdsa.PrivateKey
	PEM   []byte
	mu    sync.Mutex
	cache map[string]*tls.Certificate
}

func LoadCA(dir string) (*CA, error) {
	if e := os.MkdirAll(dir, 0700); e != nil {
		return nil, e
	}
	cp, kp := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key")
	cert, e := os.ReadFile(cp)
	if os.IsNotExist(e) {
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			return nil, e
		}
		serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
		t := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "Valorant Capture Local CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(2, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
		der, e := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)
		if e != nil {
			return nil, e
		}
		kb, e := x509.MarshalECPrivateKey(key)
		if e != nil {
			return nil, e
		}
		cert = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		if e = os.WriteFile(kp, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0600); e != nil {
			return nil, e
		}
		if e = os.WriteFile(cp, cert, 0644); e != nil {
			return nil, e
		}
	} else if e != nil {
		return nil, e
	}
	key, e := os.ReadFile(kp)
	if e != nil {
		return nil, e
	}
	pair, e := tls.X509KeyPair(cert, key)
	if e != nil {
		return nil, e
	}
	parsed, e := x509.ParseCertificate(pair.Certificate[0])
	if e != nil {
		return nil, e
	}
	k, ok := pair.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("CA must be ECDSA")
	}
	if !parsed.IsCA || time.Now().Before(parsed.NotBefore) || !time.Now().Before(parsed.NotAfter) {
		return nil, errors.New("local CA is expired or invalid")
	}
	return &CA{Cert: parsed, Key: k, PEM: cert, cache: map[string]*tls.Certificate{}}, nil
}
func (c *CA) leaf(host string) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if v := c.cache[host]; v != nil {
		return v, nil
	}
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return nil, e
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	t := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: host}, DNSNames: []string{host}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(0, 0, 7), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, t, c.Cert, &key.PublicKey, c.Key)
	if e != nil {
		return nil, e
	}
	v := &tls.Certificate{Certificate: [][]byte{der, c.Cert.Raw}, PrivateKey: key}
	if len(c.cache) > 128 {
		c.cache = map[string]*tls.Certificate{}
	}
	c.cache[host] = v
	return v, nil
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c bufferedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

func serverName(r *bufio.Reader) (host string) {
	var hello []byte
	for offset := 0; offset+5 <= r.Size(); {
		header, err := r.Peek(offset + 5)
		if err != nil || header[offset] != 22 || header[offset+1] != 3 {
			return ""
		}
		size := int(binary.BigEndian.Uint16(header[offset+3:]))
		if size == 0 || size > 16384 || offset+5+size > r.Size() {
			return ""
		}
		record, err := r.Peek(offset + 5 + size)
		if err != nil {
			return ""
		}
		hello = append(hello, record[offset+5:offset+5+size]...)
		offset += 5 + size
		if len(hello) < 4 {
			continue
		}
		length := int(hello[1])<<16 | int(hello[2])<<8 | int(hello[3])
		if hello[0] != 1 || length < 38 || length > 65535 {
			return ""
		}
		if len(hello) >= length+4 {
			return clientHelloName(hello[4 : length+4])
		}
	}
	return ""
}

func clientHelloName(hello []byte) string {
	if len(hello) < 35 {
		return ""
	}
	i := 34
	take := func(lengthBytes int) []byte {
		if i+lengthBytes > len(hello) {
			return nil
		}
		size := int(hello[i])
		if lengthBytes == 2 {
			size = int(binary.BigEndian.Uint16(hello[i:]))
		}
		i += lengthBytes
		if i+size > len(hello) {
			return nil
		}
		value := hello[i : i+size]
		i += size
		return value
	}
	if session := take(1); session == nil || len(session) > 32 {
		return ""
	}
	if ciphers := take(2); len(ciphers) == 0 || len(ciphers)%2 != 0 {
		return ""
	}
	if compression := take(1); len(compression) == 0 {
		return ""
	}
	extensions := take(2)
	if extensions == nil || i != len(hello) {
		return ""
	}
	host := ""
	seen := map[uint16]bool{}
	for len(extensions) > 0 {
		if len(extensions) < 4 {
			return ""
		}
		kind, size := binary.BigEndian.Uint16(extensions), int(binary.BigEndian.Uint16(extensions[2:]))
		if seen[kind] || size > len(extensions)-4 {
			return ""
		}
		seen[kind] = true
		value := extensions[4 : 4+size]
		extensions = extensions[4+size:]
		switch kind {
		case 0:
			if len(value) < 5 || int(binary.BigEndian.Uint16(value)) != len(value)-2 ||
				value[2] != 0 || int(binary.BigEndian.Uint16(value[3:])) != len(value)-5 {
				return ""
			}
			host = strings.ToLower(string(value[5:]))
		case 16:
			if len(value) < 3 || int(binary.BigEndian.Uint16(value)) != len(value)-2 {
				return ""
			}
			protocols, http1 := value[2:], false
			for len(protocols) > 0 {
				size := int(protocols[0])
				if size == 0 || size >= len(protocols) {
					return ""
				}
				http1 = http1 || string(protocols[1:1+size]) == "http/1.1"
				protocols = protocols[1+size:]
			}
			if !http1 {
				return ""
			}
		case 0xfe0d:
			return ""
		}
	}
	return host
}

type cappedBuffer struct {
	bytes.Buffer
	overflow bool
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	remain := (2 << 20) - b.Len()
	if remain > 0 {
		_, _ = b.Buffer.Write(p[:min(remain, n)])
	}
	if n > remain {
		b.overflow = true
	}
	return n, nil
}

func (p *Proxy) verifiedTLS(ctx context.Context, target, host string) (*tls.Conn, error) {
	limit := p.tlsHandshakeTimeout
	if limit <= 0 {
		limit = 10 * time.Second
	}
	bounded, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	conn, err := p.dial(bounded, "tcp", target)
	if err != nil {
		return nil, tlsFailure("upstream_dial", err)
	}
	upstream := tls.Client(conn, &tls.Config{ServerName: host, RootCAs: p.upstreamRoots,
		MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}})
	if err = upstream.HandshakeContext(bounded); err != nil {
		upstream.Close()
		return nil, tlsFailure("upstream_handshake", err)
	}
	p.tls.verified(true)
	return upstream, nil
}

func (p *Proxy) tcp(ctx context.Context, conn net.Conn, target string) error {
	_, port, _ := net.SplitHostPort(target)
	if port != "443" {
		return p.tunnel(ctx, conn, target)
	}
	if p.tls.disabled() {
		p.tls.bypassed()
		return p.tunnel(ctx, conn, target)
	}
	reader := bufio.NewReaderSize(conn, 65536)
	conn.SetReadDeadline(time.Now().Add(8 * time.Second))
	sni := serverName(reader)
	conn.SetReadDeadline(time.Time{})
	bc := bufferedConn{conn, reader}
	if !allowedHost(sni) {
		return p.tunnel(ctx, bc, target)
	}
	cert, e := p.CA.leaf(sni)
	if e != nil {
		p.tls.disable(tlsFailure("local_certificate", e))
		p.tls.bypassed()
		return p.tunnel(ctx, bc, target)
	}
	// Keep the client's original Hello untouched until the original destination
	// has completed a verified upstream handshake. A failed interception must
	// not replace the certificate of a connection that can work end-to-end.
	upstream, e := p.verifiedTLS(ctx, target, sni)
	if e != nil {
		if ctx.Err() != nil {
			return e
		}
		p.tls.disable(e)
		p.tls.bypassed()
		return p.tunnel(ctx, bc, target)
	}
	defer upstream.Close()
	if p.tls.disabled() {
		upstream.Close()
		p.tls.bypassed()
		return p.tunnel(ctx, bc, target)
	}
	client := tls.Server(bc, &tls.Config{Certificates: []tls.Certificate{*cert}, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}})
	hs, cancel := context.WithTimeout(ctx, 10*time.Second)
	e = client.HandshakeContext(hs)
	cancel()
	if e != nil {
		failure := tlsFailure("client_handshake", e)
		if ctx.Err() == nil {
			// This connection cannot be downgraded after sending a certificate.
			// Stop interception so the game's subsequent retry is end-to-end.
			p.tls.disable(failure)
		}
		return failure
	}
	p.tls.verified(false)
	defer client.Close()
	var upstreamMu sync.Mutex
	first := true
	transport := &http.Transport{Proxy: nil, DialTLSContext: func(c context.Context, n, a string) (net.Conn, error) {
		upstreamMu.Lock()
		useFirst := first
		first = false
		upstreamMu.Unlock()
		if useFirst {
			return upstream, nil
		}
		return p.verifiedTLS(c, target, sni)
	}, TLSHandshakeTimeout: 10 * time.Second, DisableCompression: true, ResponseHeaderTimeout: 20 * time.Second, ExpectContinueTimeout: time.Second, MaxIdleConnsPerHost: 2}
	defer transport.CloseIdleConnections()
	r := bufio.NewReader(client)
	for {
		req, e := http.ReadRequest(r)
		if e != nil {
			return e
		}
		req = req.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
			Got1xxResponse: func(code int, header textproto.MIMEHeader) error {
				// RoundTrip consumes informational responses. Forward them before
				// waiting for the final response, including Expect: 100-continue.
				response := &http.Response{StatusCode: code, ProtoMajor: 1, ProtoMinor: 1, Header: http.Header(header), Body: http.NoBody}
				return response.Write(client)
			},
		}))
		req.RequestURI = ""
		req.URL.Scheme = "https"
		req.URL.Host = net.JoinHostPort(sni, "443")
		req.Header.Del("Proxy-Authorization")
		req.Header.Del("Proxy-Connection")
		captureRequest := captureResource(req.Method, req.URL) != "" && allowedHost(strings.TrimSuffix(req.Host, ":443"))
		if captureRequest {
			req.Header.Set("Accept-Encoding", "identity")
		}
		res, e := transport.RoundTrip(req)
		if e != nil {
			var failure *tlsStageError
			if errors.As(e, &failure) {
				p.tls.disable(failure)
				return failure
			}
			return tlsFailure("http_forward", e)
		}
		if res.StatusCode == http.StatusSwitchingProtocols {
			upstream, ok := res.Body.(io.ReadWriteCloser)
			if !ok {
				res.Body.Close()
				return errors.New("upstream upgrade is not duplex")
			}
			res.Body = http.NoBody
			if err := res.Write(client); err != nil {
				upstream.Close()
				return err
			}
			return relayUpgraded(ctx, client, r, upstream)
		}
		var capture *cappedBuffer
		original := res.Body
		if captureRequest && res.StatusCode >= 200 && res.StatusCode < 300 && res.Header.Get("Content-Encoding") == "" {
			capture = &cappedBuffer{}
			res.Body = struct {
				io.Reader
				io.Closer
			}{io.TeeReader(original, capture), original}
		}
		e = res.Write(client)
		res.Body.Close()
		if e != nil {
			return e
		}
		if capture != nil && !capture.overflow {
			body := append([]byte(nil), capture.Bytes()...)
			p.observeHTTP(ctx, req.Method, req.URL.String(), body)
		}
		if req.Close || res.Close {
			return nil
		}
	}
}

func relayUpgraded(ctx context.Context, client net.Conn, buffered *bufio.Reader, upstream io.ReadWriteCloser) error {
	defer upstream.Close()
	stop := context.AfterFunc(ctx, func() { client.Close(); upstream.Close() })
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(upstream, buffered)
		_ = upstream.Close()
	}()
	_, err := io.Copy(client, upstream)
	client.Close()
	<-done
	return err
}
