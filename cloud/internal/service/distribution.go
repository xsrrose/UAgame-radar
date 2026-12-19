package service

import (
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var routerProfiles = []struct {
	Profile string
	Target  string
	Label   string
}{
	{"x86_64", "amd64", "x86-64"},
	{"aarch64_generic", "arm64", "ARM64 通用"},
	{"aarch64_cortex-a53", "arm64", "ARM64 Cortex-A53"},
	{"arm_cortex-a7_neon-vfpv4", "armv7", "ARMv7 Cortex-A7"},
	{"arm_cortex-a9_neon", "armv7", "ARMv7 Cortex-A9"},
	{"arm_cortex-a15_neon-vfpv4", "armv7", "ARMv7 Cortex-A15"},
	{"arm_cortex-a5_neon-vfpv4", "armv7", "ARMv7 Cortex-A5"},
	{"mipsel_24kc", "mipsle", "MIPSLE 24Kc"},
}

func (s *Service) installToken(w http.ResponseWriter, r *http.Request) {
	ss, ok := s.auth(r)
	if !ok || ss.Share || ss.Role != "viewer" {
		http.Error(w, "owner login required", 403)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rm := s.rooms[ss.Room]
	if rm == nil || !rm.Expires.After(time.Now()) {
		http.Error(w, "expired", 401)
		return
	}
	rm.installToken = randomToken()
	rm.installExpires = time.Now().Add(10 * time.Minute)
	if rm.Expires.Before(rm.installExpires) {
		rm.installExpires = rm.Expires
	}
	endpoint := s.cfg.PublicURL + "/install/windows.ps1?token=" + rm.installToken
	writeJSON(w, 200, map[string]any{"command": windowsInstallCommand(endpoint), "expires_at": rm.installExpires})
}
func (s *Service) distributionAuth(r *http.Request) bool {
	if ss, ok := s.auth(r); ok && ss.Role == "viewer" && !ss.Share {
		return true
	}
	return s.installationTokenAuth(r)
}
func (s *Service) distributionStatus(w http.ResponseWriter, r *http.Request) {
	ss, ok := s.auth(r)
	if !ok || ss.Share || ss.Role != "viewer" {
		http.Error(w, "owner login required", 403)
		return
	}
	profiles := make([]map[string]any, 0, len(routerProfiles))
	compiled := 0
	for _, profile := range routerProfiles {
		name := "collector-" + profile.Profile + ".tar.gz"
		info, err := os.Stat(filepath.Join(s.cfg.DistRoot, name))
		available := err == nil && info.Mode().IsRegular() && info.Size() > 0
		row := map[string]any{"profile": profile.Profile, "target": profile.Target, "label": profile.Label, "available": available}
		if available {
			compiled++
			row["bytes"] = info.Size()
		}
		profiles = append(profiles, row)
	}
	writeJSON(w, 200, map[string]any{"compiled": compiled, "total": len(routerProfiles), "profiles": profiles})
}
func (s *Service) installationTokenAuth(r *http.Request) bool {
	token := r.URL.Query().Get("token")
	if len(token) != 64 {
		return false
	}
	if _, err := hex.DecodeString(token); err != nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for _, rm := range s.rooms {
		if rm.Expires.After(now) && rm.installExpires.After(now) && subtle.ConstantTimeCompare([]byte(token), []byte(rm.installToken)) == 1 {
			return true
		}
	}
	return false
}
func (s *Service) installScript(w http.ResponseWriter, r *http.Request) {
	if !s.installationTokenAuth(r) {
		http.Error(w, "installation login expired", 401)
		return
	}
	b, e := os.ReadFile(s.cfg.InstallScript)
	if e != nil {
		http.Error(w, "installer unavailable", 503)
		return
	}
	text := unixLineEndings(string(b))
	text = strings.ReplaceAll(text, "@@ORIGIN@@", s.cfg.PublicURL)
	text = strings.ReplaceAll(text, "@@TOKEN@@", r.URL.Query().Get("token"))
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Write([]byte(text))
}

func unixLineEndings(text string) string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	return strings.ReplaceAll(text, "\r", "")
}

func (s *Service) download(w http.ResponseWriter, r *http.Request) {
	if !s.distributionAuth(r) {
		http.Error(w, "installation login expired", 401)
		return
	}
	file := r.PathValue("file")
	windowsDownload := file == "ZeroRadar-Gateway-Windows-x64-Setup.exe" || file == "ZeroRadar-Gateway-Windows-x64.exe"
	allowed := windowsDownload || file == "ZeroRadar-Gateway-Windows-x64-Setup.exe.sha256" || file == "ZeroRadar-Gateway-Windows-x64.exe.sha256" || file == "checksums.sha256"
	for _, profile := range routerProfiles {
		allowed = allowed || file == "collector-"+profile.Profile+".tar.gz"
	}
	if !allowed || filepath.Base(file) != file || strings.ContainsAny(file, "/\\") {
		http.NotFound(w, r)
		return
	}
	if windowsDownload {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="`+file+`"`)
	}
	http.ServeFile(w, r, filepath.Join(s.cfg.DistRoot, file))
}
