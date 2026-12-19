//go:build !linux

package collector

import (
	"context"
	"errors"
)

type RawCapture struct{}

func StartRawCapture(context.Context, string, string, *Observer) (*RawCapture, error) {
	return nil, errors.New("passive UDP capture requires Linux/OpenWrt")
}

func (*RawCapture) Close() {}
