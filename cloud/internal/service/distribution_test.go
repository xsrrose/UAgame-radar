package service

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWindowsInstallerRequiresOwner(t *testing.T) {
	for _, name := range []string{"ZeroRadar-Gateway-Windows-x64-Setup.exe", "ZeroRadar-Gateway-Windows-x64.exe"} {
		t.Run(name, func(t *testing.T) { testWindowsInstallerRequiresOwner(t, name) })
	}
}

func TestRetiredSinglePCDownloadsUnavailable(t *testing.T) {
	s, h, _ := setup(t)
	s.cfg.DistRoot = t.TempDir()
	owner := loginTest(t, h, "card-one", "viewer")
	for _, name := range []string{
		"ZeroRadar-Lite-Windows-x64-Setup.exe",
		"ZeroRadar-Lite-Windows-x64-Setup.exe.sha256",
		"collector-windows-amd64.exe",
		"collector-windows-amd64.zip",
		"collector-windows-amd64.tar.gz",
	} {
		if err := os.WriteFile(filepath.Join(s.cfg.DistRoot, name), []byte("retired-fixture"), 0600); err != nil {
			t.Fatal(err)
		}
		api(t, h, "GET", "/downloads/"+name, owner["token"].(string), "", 404)
	}
}

func TestRouterDownloadsAvailable(t *testing.T) {
	s, h, _ := setup(t)
	s.cfg.DistRoot = t.TempDir()
	owner := loginTest(t, h, "card-one", "viewer")
	for _, profile := range []string{"x86_64", "aarch64_generic", "aarch64_cortex-a53", "arm_cortex-a7_neon-vfpv4", "arm_cortex-a9_neon", "arm_cortex-a15_neon-vfpv4", "arm_cortex-a5_neon-vfpv4", "mipsel_24kc"} {
		name := "collector-" + profile + ".tar.gz"
		if err := os.WriteFile(filepath.Join(s.cfg.DistRoot, name), []byte("router-fixture"), 0600); err != nil {
			t.Fatal(err)
		}
		request, _ := http.NewRequest(http.MethodGet, h.URL+"/downloads/"+name, nil)
		request.Header.Set("Authorization", "Bearer "+owner["token"].(string))
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil || response.StatusCode != 200 || string(body) != "router-fixture" {
			t.Fatalf("router download %s: status=%d error=%v", name, response.StatusCode, err)
		}
	}
}

func TestDistributionStatusReportsBuiltProfiles(t *testing.T) {
	s, h, _ := setup(t)
	s.cfg.DistRoot = t.TempDir()
	owner := loginTest(t, h, "card-one", "viewer")
	capture := loginTest(t, h, "card-one", "capture")
	api(t, h, "GET", "/api/distribution-status", "", "", 403)
	api(t, h, "GET", "/api/distribution-status", capture["token"].(string), "", 403)
	for _, profile := range routerProfiles[:3] {
		name := "collector-" + profile.Profile + ".tar.gz"
		if err := os.WriteFile(filepath.Join(s.cfg.DistRoot, name), []byte("router-fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	status := api(t, h, "GET", "/api/distribution-status", owner["token"].(string), "", 200)
	if status["compiled"] != float64(3) || status["total"] != float64(len(routerProfiles)) {
		t.Fatalf("unexpected distribution summary: %#v", status)
	}
	profiles, ok := status["profiles"].([]any)
	if !ok || len(profiles) != len(routerProfiles) {
		t.Fatalf("unexpected profile list: %#v", status["profiles"])
	}
	first, ok := profiles[0].(map[string]any)
	if !ok || first["available"] != true || first["profile"] != routerProfiles[0].Profile {
		t.Fatalf("unexpected first profile: %#v", profiles[0])
	}
}

func testWindowsInstallerRequiresOwner(t *testing.T, name string) {
	s, h, _ := setup(t)
	s.cfg.DistRoot = t.TempDir()
	if err := os.WriteFile(filepath.Join(s.cfg.DistRoot, name), []byte("installer-fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	owner := loginTest(t, h, "card-one", "viewer")
	capture := loginTest(t, h, "card-one", "capture")
	api(t, h, "GET", "/downloads/"+name, "", "", 401)
	api(t, h, "GET", "/downloads/"+name, capture["token"].(string), "", 401)
	api(t, h, "GET", "/downloads/arbitrary.exe", owner["token"].(string), "", 404)
	share := api(t, h, "POST", "/api/share", owner["token"].(string), "", 200)
	secret := strings.Split(share["url"].(string), "#share=")[1]
	exchange, err := http.Post(h.URL+"/api/share/exchange", "application/json", strings.NewReader(`{"token":"`+secret+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(exchange.Cookies()) == 0 {
		t.Fatal("missing shared session")
	}
	shareToken := exchange.Cookies()[0].Value
	exchange.Body.Close()
	api(t, h, "GET", "/downloads/"+name, shareToken, "", 401)
	request, _ := http.NewRequest(http.MethodGet, h.URL+"/downloads/"+name, nil)
	request.Header.Set("Authorization", "Bearer "+owner["token"].(string))
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != 200 || string(body) != "installer-fixture" {
		t.Fatalf("installer unavailable: status=%d error=%v", response.StatusCode, err)
	}
	if response.Header.Get("Content-Disposition") != `attachment; filename="`+name+`"` {
		t.Fatal("installer attachment header missing")
	}
}
