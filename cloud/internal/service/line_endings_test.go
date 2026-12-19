package service

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRouterScriptsUseUnixLineEndings(t *testing.T) {
	if strings.ContainsRune(windowsBootstrap, '\r') {
		t.Fatal("embedded Windows bootstrap contains carriage returns")
	}
	for _, name := range []string{"router-install.sh", "arena-radar-router.init", "arena-radar-router.htm", "arena-radar-router-menu.json"} {
		data, err := os.ReadFile(filepath.Join("..", "..", "deploy", name))
		if err != nil {
			t.Fatal(err)
		}
		if strings.ContainsRune(string(data), '\r') {
			t.Fatalf("%s contains carriage returns", name)
		}
	}
	installer, err := os.ReadFile(filepath.Join("..", "..", "deploy", "router-install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(installer), "#!/bin/sh\nset -e\nset -u\n") {
		t.Fatal("installer must split shell options for BusyBox ash compatibility")
	}
}

func TestRouterInstallNormalizesCRLF(t *testing.T) {
	s, h, _ := setup(t)
	s.cfg.InstallScript = filepath.Join(t.TempDir(), "router.sh")
	script := "#!/bin/sh\r\nset -eu\r\norigin='@@ORIGIN@@'\r\ntoken='@@TOKEN@@'\r\n"
	if err := os.WriteFile(s.cfg.InstallScript, []byte(script), 0600); err != nil {
		t.Fatal(err)
	}
	owner := loginTest(t, h, "card-one", "viewer")
	api(t, h, "POST", "/api/install-token", owner["token"].(string), "", 200)
	s.mu.Lock()
	installationToken := s.rooms[owner["room"].(string)].installToken
	s.mu.Unlock()
	response, err := http.Get(h.URL + "/install/router.sh?token=" + installationToken)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != 200 {
		t.Fatalf("installer status=%d error=%v", response.StatusCode, err)
	}
	if strings.ContainsRune(string(body), '\r') || !strings.HasPrefix(string(body), "#!/bin/sh\nset -eu\n") {
		t.Fatalf("installer was not normalized to LF: %q", body)
	}
}
