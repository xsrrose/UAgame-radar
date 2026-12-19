package service

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"sync"
	"time"
)

type Decoder interface {
	Feed([]byte) error
	Close()
}
type Factory func(context.Context, func([]byte)) (Decoder, error)
type Process struct {
	input  chan []byte
	cancel context.CancelFunc
	done   chan struct{}
	once   sync.Once
}

func PythonFactory(python, script, decoderDir string) Factory {
	return CommandFactory(python, "-X", "utf8", "-u", script, "--decoder", decoderDir)
}

func NativeFactory(binary, data, maps string) Factory {
	return CommandFactory(binary, "--data", data, "--maps", maps)
}

func CommandFactory(command string, args ...string) Factory {
	return func(parent context.Context, publish func([]byte)) (Decoder, error) {
		ctx, cancel := context.WithCancel(parent)
		cmd := exec.CommandContext(ctx, command, args...)
		in, e := cmd.StdinPipe()
		if e != nil {
			cancel()
			return nil, e
		}
		out, e := cmd.StdoutPipe()
		if e != nil {
			cancel()
			return nil, e
		}
		// Decoder exceptions carry packet material; stderr is deliberately not forwarded.
		cmd.Stderr = io.Discard
		if e = cmd.Start(); e != nil {
			cancel()
			return nil, e
		}
		p := &Process{input: make(chan []byte, 64), cancel: cancel, done: make(chan struct{})}
		ready := make(chan struct{})
		var readyOnce sync.Once
		go func() {
			scan := bufio.NewScanner(out)
			scan.Buffer(make([]byte, 65536), 2<<20)
			for scan.Scan() {
				b := append([]byte(nil), scan.Bytes()...)
				var x struct {
					Ready bool `json:"ready"`
				}
				if json.Unmarshal(b, &x) == nil && x.Ready {
					readyOnce.Do(func() { close(ready) })
					continue
				}
				if json.Valid(b) {
					publish(b)
				}
			}
			cancel()
		}()
		go func() {
			defer in.Close()
			tick := time.NewTicker(time.Second)
			defer tick.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case b := <-p.input:
					if _, e := in.Write(append(b, '\n')); e != nil {
						cancel()
						return
					}
				case <-tick.C:
					if _, e := io.WriteString(in, "{\"tick\":true}\n"); e != nil {
						cancel()
						return
					}
				}
			}
		}()
		go func() { _ = cmd.Wait(); cancel(); close(p.done) }()
		select {
		case <-ready:
			return p, nil
		case <-p.done:
			return nil, errors.New("decoder failed to initialize")
		case <-time.After(20 * time.Second):
			p.Close()
			return nil, errors.New("decoder initialization timeout")
		case <-ctx.Done():
			p.Close()
			return nil, ctx.Err()
		}
	}
}
func (p *Process) Feed(b []byte) error {
	select {
	case <-p.done:
		return errors.New("decoder stopped")
	default:
	}
	// WebSocket JSON encoders may include trailing LF or pretty-print records.
	// Own a compact copy so one accepted message always becomes one JSONL line.
	var compact bytes.Buffer
	if err := json.Compact(&compact, b); err != nil {
		return errors.New("invalid decoder record")
	}
	return p.enqueue(compact.Bytes(), 5*time.Second)
}

func (p *Process) enqueue(b []byte, timeout time.Duration) error {
	// Hold the ACK during short bursts so the producer follows decoder capacity.
	// Stay below the collector's 10-second ACK deadline and keep the queue bounded.
	select {
	case <-p.done:
		return errors.New("decoder stopped")
	case p.input <- b:
		return nil
	default:
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-p.done:
		return errors.New("decoder stopped")
	case p.input <- b:
		return nil
	case <-timer.C:
		return errors.New("decoder backpressure")
	}
}
func (p *Process) Close() { p.once.Do(func() { p.cancel(); <-p.done }) }
