package service

import (
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"net/http"
	"strings"
	"unicode/utf16"
)

//go:embed router-bootstrap.ps1
var windowsBootstrap string

func windowsInstallCommand(endpoint string) string {
	quoted := "'" + strings.ReplaceAll(endpoint, "'", "''") + "'"
	loader := "$ErrorActionPreference='Stop'; try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12; $client=New-Object Net.WebClient; $client.Encoding=[Text.Encoding]::UTF8; & ([scriptblock]::Create($client.DownloadString(" + quoted + "))) } catch { Write-Host ('Installation failed: '+$_.Exception.Message) -ForegroundColor Red; exit 1 }"
	units := utf16.Encode([]rune(loader))
	bytes := make([]byte, len(units)*2)
	for i, unit := range units {
		binary.LittleEndian.PutUint16(bytes[i*2:], unit)
	}
	return "powershell.exe -NoLogo -NoProfile -EncodedCommand " + base64.StdEncoding.EncodeToString(bytes)
}

func (s *Service) windowsInstallScript(w http.ResponseWriter, r *http.Request) {
	if !s.installationTokenAuth(r) {
		http.Error(w, "installation login expired; generate a new command in the portal", 401)
		return
	}
	endpoint := s.cfg.PublicURL + "/install/router.sh?token=" + r.URL.Query().Get("token")
	text := unixLineEndings(windowsBootstrap)
	text = strings.ReplaceAll(text, "@@ROUTER_URL_BASE64@@", base64.StdEncoding.EncodeToString([]byte(endpoint)))
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write([]byte(text))
}
