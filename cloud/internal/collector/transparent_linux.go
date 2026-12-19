//go:build linux

package collector

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const soOriginalDst = 80

type Redirect struct {
	once   sync.Once
	cancel context.CancelFunc
	done   chan struct{}
}

func (p *Proxy) StartTransparent(address, device string) error {
	selected := net.ParseIP(device)
	if selected == nil {
		return errors.New("invalid transparent proxy device")
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	p.transparent = listener
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			remote, ok := conn.RemoteAddr().(*net.TCPAddr)
			if !ok || !remote.IP.Equal(selected) {
				conn.Close()
				continue
			}
			target, targetErr := originalDestination(conn)
			if targetErr != nil {
				p.tls.record(tlsFailure("original_destination", targetErr))
				conn.Close()
				continue
			}
			p.mu.Lock()
			if len(p.active) >= 256 {
				p.mu.Unlock()
				conn.Close()
				continue
			}
			p.active[conn] = true
			p.mu.Unlock()
			p.wg.Add(1)
			go func() {
				defer p.wg.Done()
				defer conn.Close()
				defer func() { p.mu.Lock(); delete(p.active, conn); p.mu.Unlock() }()
				p.tls.record(p.tcp(p.ctx, conn, target))
			}()
		}
	}()
	return nil
}

func originalDestination(conn net.Conn) (string, error) {
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return "", errors.New("not a TCP connection")
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return "", err
	}
	var address [16]byte
	length := uint32(len(address))
	var socketErr syscall.Errno
	if err = raw.Control(func(fd uintptr) {
		_, _, socketErr = syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, syscall.SOL_IP, soOriginalDst, uintptr(unsafe.Pointer(&address[0])), uintptr(unsafe.Pointer(&length)), 0)
	}); err != nil {
		return "", err
	}
	if socketErr != 0 || length < 8 || address[0] != syscall.AF_INET {
		return "", errors.New("original destination unavailable")
	}
	port := int(binary.BigEndian.Uint16(address[2:4]))
	ip := net.IPv4(address[4], address[5], address[6], address[7])
	return net.JoinHostPort(ip.String(), strconv.Itoa(port)), nil
}

func StartOpenWrtRedirect(ctx context.Context, device, listenAddress string, proxies ...*Proxy) (*Redirect, error) {
	_, portText, err := net.SplitHostPort(listenAddress)
	if err != nil {
		return nil, errors.New("invalid redirect configuration")
	}
	var diagnostics *tlsDiagnostics
	var changed <-chan struct{}
	if len(proxies) > 0 && proxies[0] != nil {
		diagnostics = &proxies[0].tls
		changed = diagnostics.changed
	}
	resolve := func(ctx context.Context) []string {
		if diagnostics != nil && diagnostics.disabled() {
			return nil
		}
		result := resolveCaptureIPv4Result(ctx, net.DefaultResolver)
		if diagnostics != nil {
			diagnostics.resolution(result.FakeIPAnswers)
			if diagnostics.disabled() {
				return nil
			}
		}
		return result.Addresses
	}
	addresses := resolve(ctx)
	script, err := redirectSetupScript(device, portText, addresses)
	if err != nil {
		return nil, err
	}
	_ = exec.Command("nft", "delete", "table", "inet", "zero_radar").Run()
	if err := applyRedirect(ctx, script); err != nil {
		return nil, err
	}
	refreshCtx, cancel := context.WithCancel(ctx)
	redirect := &Redirect{cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(redirect.done)
		maintainRedirect(refreshCtx, redirectRefreshInterval, resolve, applyRedirect, changed)
	}()
	go func() { <-refreshCtx.Done(); redirect.Close() }()
	return redirect, nil
}

func applyRedirect(ctx context.Context, script string) error {
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(bounded, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	if output, err := cmd.CombinedOutput(); err != nil {
		return errors.New("nft redirect failed: " + string(output))
	}
	return nil
}

func CleanupOpenWrtRedirect() {
	_ = exec.Command("nft", "delete", "table", "inet", "zero_radar").Run()
}

func (r *Redirect) Close() {
	if r != nil {
		r.once.Do(func() {
			r.cancel()
			<-r.done
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = exec.CommandContext(ctx, "nft", "delete", "table", "inet", "zero_radar").Run()
		})
	}
}
