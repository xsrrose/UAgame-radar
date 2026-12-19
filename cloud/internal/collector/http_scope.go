package collector

import (
	"net/url"
	"strings"
)

var captureTLSHosts = [...]string{"alpha1-glz-redge.val.qq.com"}

func allowedHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, allowed := range captureTLSHosts {
		if host == allowed {
			return true
		}
	}
	return false
}

func captureResource(method string, u *url.URL) string {
	if method != "GET" || u == nil || u.Scheme != "https" || u.User != nil ||
		!allowedHost(u.Hostname()) || (u.Port() != "" && u.Port() != "443") || u.RawPath != "" {
		return ""
	}
	parts := strings.Split(u.Path, "/")
	if len(parts) != 5 || parts[1] != "core-game" || parts[2] != "v1" || !uuidPath(parts[4]) {
		return ""
	}
	if parts[3] == "matches" || parts[3] == "players" {
		return parts[3]
	}
	return ""
}

func uuidPath(value string) bool {
	if len(value) != 36 {
		return false
	}
	for i, c := range value {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
		} else if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}
