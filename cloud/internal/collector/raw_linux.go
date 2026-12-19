//go:build linux

package collector

import (
	"context"
	"errors"
	"net"
	"sync"
	"syscall"
	"time"
)

const ethernetAll = 0x0003

type RawCapture struct {
	fd   int
	once sync.Once
	wg   sync.WaitGroup
}

func networkShort(value uint16) uint16 { return value<<8 | value>>8 }

func StartRawCapture(ctx context.Context, interfaceName, device string, observer *Observer) (*RawCapture, error) {
	if observer == nil {
		return nil, errors.New("observer required")
	}
	selected := net.ParseIP(device)
	if selected == nil {
		return nil, errors.New("invalid capture device IP")
	}
	iface, err := net.InterfaceByName(interfaceName)
	if err != nil {
		return nil, err
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(networkShort(ethernetAll)))
	if err != nil {
		return nil, err
	}
	if err = syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: networkShort(ethernetAll), Ifindex: iface.Index}); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 4<<20)
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Sec: 1})
	capture := &RawCapture{fd: fd}
	capture.wg.Add(1)
	go func() {
		defer capture.wg.Done()
		buffer := make([]byte, 65536)
		for {
			n, _, readErr := syscall.Recvfrom(fd, buffer, 0)
			if readErr != nil {
				select {
				case <-ctx.Done():
					return
				default:
				}
				if readErr == syscall.EINTR {
					continue
				}
				if readErr == syscall.EAGAIN || readErr == syscall.EWOULDBLOCK {
					time.Sleep(10 * time.Millisecond)
					continue
				}
				return
			}
			frame := buffer[:n]
			packet, ok := inspectSelectedFrame(frame, selected)
			if ok {
				observer.Frame(frame, packet)
			}
		}
	}()
	go func() {
		<-ctx.Done()
		capture.Close()
	}()
	return capture, nil
}

func (c *RawCapture) Close() {
	if c == nil {
		return
	}
	c.once.Do(func() { _ = syscall.Close(c.fd) })
	c.wg.Wait()
}
