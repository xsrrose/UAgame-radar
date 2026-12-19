//go:build !linux

package collector

import (
	"context"
	"errors"
)

type Redirect struct{}

func (*Proxy) StartTransparent(string, string) error {
	return errors.New("transparent TLS capture requires Linux/OpenWrt")
}
func StartOpenWrtRedirect(context.Context, string, string, ...*Proxy) (*Redirect, error) {
	return nil, errors.New("transparent TLS capture requires Linux/OpenWrt")
}
func CleanupOpenWrtRedirect() {}
func (*Redirect) Close()      {}
