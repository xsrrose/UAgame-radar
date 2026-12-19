package service

import (
	"encoding/base64"
	"encoding/binary"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

func decodeWindowsCommand(t *testing.T, command string) string {
	t.Helper()
	const prefix = "powershell.exe -NoLogo -NoProfile -EncodedCommand "
	if !strings.HasPrefix(command, prefix) || len(command) > 8191 || strings.ContainsAny(command, "\r\n") {
		t.Fatal("expected a single CMD/PowerShell-compatible command")
	}
	data, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(command, prefix))
	if err != nil || len(data)%2 != 0 {
		t.Fatal("invalid UTF-16LE command")
	}
	units := make([]uint16, len(data)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(data[i*2:])
	}
	return string(utf16.Decode(units))
}

func TestWindowsRouterInstallBootstrap(t *testing.T) {
	s, h, _ := setup(t)
	s.cfg.InstallScript = filepath.Join(t.TempDir(), "router.sh")
	if err := os.WriteFile(s.cfg.InstallScript, []byte("origin='@@ORIGIN@@'\ntoken='@@TOKEN@@'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	owner := loginTest(t, h, "card-one", "viewer")
	capture := loginTest(t, h, "card-one", "capture")
	api(t, h, "POST", "/api/install-token", "", "", 403)
	api(t, h, "POST", "/api/install-token", capture["token"].(string), "", 403)
	generated := api(t, h, "POST", "/api/install-token", owner["token"].(string), "", 200)
	s.mu.Lock()
	installationToken := s.rooms[owner["room"].(string)].installToken
	s.mu.Unlock()
	loader := decodeWindowsCommand(t, generated["command"].(string))
	if !strings.Contains(loader, "/install/windows.ps1?token="+installationToken) || strings.Contains(loader, "ExecutionPolicy") {
		t.Fatal("incorrect bootstrap loader")
	}
	get := func(path, authorization string, status int) string {
		t.Helper()
		request, _ := http.NewRequest(http.MethodGet, h.URL+path, nil)
		if authorization != "" {
			request.Header.Set("Authorization", "Bearer "+authorization)
		}
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil || response.StatusCode != status {
			t.Fatalf("bootstrap status=%d wanted=%d error=%v", response.StatusCode, status, err)
		}
		if status == 200 && (!strings.Contains(response.Header.Get("Content-Type"), "charset=utf-8") || response.Header.Get("Cache-Control") != "no-store") {
			t.Fatal("missing script response encoding/cache protection")
		}
		return string(body)
	}
	for _, path := range []string{"/install/windows.ps1", "/install/router.sh"} {
		get(path, "", 401)
		get(path, owner["token"].(string), 401)
		get(path+"?token="+strings.Repeat("0", 64), "", 401)
		get(path+"?token="+url.QueryEscape("'; Write-Host injected; #"), owner["token"].(string), 401)
	}
	body := get("/install/windows.ps1?token="+installationToken, "", 200)
	encodedURL := base64.StdEncoding.EncodeToString([]byte(s.cfg.PublicURL + "/install/router.sh?token=" + installationToken))
	if !strings.Contains(body, encodedURL) || strings.Contains(body, "@@ROUTER_URL_BASE64@@") {
		t.Fatal("missing bounded installer token")
	}
	if !strings.Contains(body, "arena-radar-router.main.ui_port") || !strings.Contains(body, "http://%s:%s/#admin=%s") {
		t.Fatal("bootstrap does not return the persistent management UI link")
	}
	router := get("/install/router.sh?token="+installationToken, "", 200)
	if !strings.Contains(router, installationToken) || strings.Contains(router, "@@") {
		t.Fatal("router installer token substitution failed")
	}
	api(t, h, "POST", "/api/install-token", owner["token"].(string), "", 200)
	get("/install/windows.ps1?token="+installationToken, "", 401)
	s.mu.Lock()
	rm := s.rooms[owner["room"].(string)]
	installationToken = rm.installToken
	rm.installExpires = time.Now().Add(-time.Second)
	s.mu.Unlock()
	get("/install/windows.ps1?token="+installationToken, "", 401)
	s.mu.Lock()
	rm.installExpires = time.Now().Add(time.Minute)
	rm.Expires = time.Now().Add(-time.Second)
	s.mu.Unlock()
	get("/install/windows.ps1?token="+installationToken, "", 401)
}

func TestWindowsInstallLifetimeAndShare(t *testing.T) {
	s, h, _ := setup(t)
	owner := loginTest(t, h, "card-one", "viewer")
	share := api(t, h, "POST", "/api/share", owner["token"].(string), "", 200)
	secret := strings.Split(share["url"].(string), "#share=")[1]
	response, err := http.Post(h.URL+"/api/share/exchange", "application/json", strings.NewReader(`{"token":"`+secret+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if len(response.Cookies()) == 0 {
		t.Fatal("missing shared session")
	}
	api(t, h, "POST", "/api/install-token", response.Cookies()[0].Value, "", 403)
	s.mu.Lock()
	rm := s.rooms[owner["room"].(string)]
	rm.Expires = time.Now().Add(30 * time.Second)
	expiry := rm.Expires
	s.mu.Unlock()
	api(t, h, "POST", "/api/install-token", owner["token"].(string), "", 200)
	s.mu.Lock()
	defer s.mu.Unlock()
	if !rm.installExpires.Equal(expiry) {
		t.Fatal("installation token outlives the room")
	}
}

func TestWindowsCommandQuotesConfiguredOrigin(t *testing.T) {
	loader := decodeWindowsCommand(t, windowsInstallCommand("https://example.test/a'b"))
	if !strings.Contains(loader, "DownloadString('https://example.test/a''b')") {
		t.Fatal("PowerShell URL quoting failed")
	}
}
