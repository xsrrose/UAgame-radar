package main

import (
	"arena-cloud/internal/service"
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:9292", "listen address")
	public := flag.String("public-url", "http://127.0.0.1:9292", "external origin")
	dev := flag.Bool("dev-http", false, "explicit plaintext local testing")
	anonymousAccess := flag.Bool("anonymous-access", os.Getenv("ARENA_ANONYMOUS_ACCESS") == "true", "temporarily disable card verification; clients use a private room code")
	cards := flag.String("cards", "var/cards.json", "test card SHA256 registry")
	state := flag.String("state", "var/rooms.json", "persistent room state")
	recordingDir := flag.String("recordings", "auto", "private recordings directory (auto: beside room state; empty: disabled)")
	recordingMaxBytes := flag.Int64("recording-max-bytes", 10<<30, "maximum compressed recording storage bytes; full storage pauses recording only")
	provider := flag.String("auth-url", "", "external HTTPS card provider")
	netverHost := flag.String("netver-host", os.Getenv("NETVER_HOST"), "NetVer V2 HTTPS origin")
	netverKeyID := flag.String("netver-key-id", os.Getenv("NETVER_KEY_ID"), "NetVer software keyId")
	netverAppKey := flag.String("netver-app-key", os.Getenv("NETVER_APP_KEY"), "NetVer software appKey")
	netverPublicKey := flag.String("netver-public-key", os.Getenv("NETVER_PUBLIC_KEY"), "NetVer RSA public key PEM path")
	netverClientVersion := flag.String("netver-client-version", "1.0.0.0", "NetVer client version")
	python := flag.String("python", "python", "Python 3.11+ executable")
	worker := flag.String("worker", "server/worker.py", "Arena room parser worker")
	parserRoot := flag.String("parser-root", "..", "Arena parser repository root")
	catalog := flag.String("catalog", "../evidence/items.json", "item catalog passed to the replay pipeline")
	ui := flag.String("ui", "../radar/RadarServer/www", "RadarWindows assets")
	web := flag.String("web", "web", "portal assets")
	dist := flag.String("dist", "dist", "authenticated router packages")
	installer := flag.String("installer", "deploy/router-install.sh", "router installer template")
	create := flag.Bool("create-test-card", false, "create test card from VR_TEST_CARD environment and exit")
	ttl := flag.Duration("ttl", 24*time.Hour, "test card lifetime")
	flag.Parse()
	if *create {
		card := os.Getenv("ARENA_TEST_CARD")
		if card == "" {
			card = os.Getenv("VR_TEST_CARD")
		}
		if len(card) < 8 {
			log.Fatal("set ARENA_TEST_CARD (at least 8 characters)")
		}
		_ = os.MkdirAll("var", 0700)
		if e := service.MakeTestCard(*cards, card, *ttl); e != nil {
			log.Fatal(e)
		}
		return
	}
	var p service.Provider = service.FileProvider{Path: *cards}
	if *netverHost != "" || *netverKeyID != "" || *netverAppKey != "" || *netverPublicKey != "" {
		publicPEM, e := os.ReadFile(*netverPublicKey)
		if e != nil {
			log.Fatal("read NetVer public key: ", e)
		}
		netver, e := service.NewNetVerProvider(*netverHost, *netverKeyID, *netverAppKey, *netverClientVersion, publicPEM, nil)
		if e != nil {
			log.Fatal("configure NetVer: ", e)
		}
		p = netver
	} else if *provider != "" {
		if len(*provider) < 8 || (*provider)[:8] != "https://" {
			log.Fatal("auth-url must be HTTPS")
		}
		p = service.HTTPProvider{URL: *provider, Secret: os.Getenv("VR_AUTH_SECRET")}
	}
	if *recordingDir == "auto" {
		*recordingDir = filepath.Join(filepath.Dir(*state), "recordings")
	}
	factory := service.CommandFactory(*python, "-X", "utf8", "-u", *worker, "--root", *parserRoot, "--catalog", *catalog)
	s, e := service.New(service.Config{PublicURL: *public, StatePath: *state, WebRoot: *web, UIRoot: *ui, DistRoot: *dist, InstallScript: *installer, Provider: p, Factory: factory, AllowHTTP: *dev, AnonymousAccess: *anonymousAccess, RecordingDir: *recordingDir, RecordingMaxBytes: *recordingMaxBytes})
	if e != nil {
		log.Fatal(e)
	}
	defer s.Close()
	h := &http.Server{Addr: *listen, Handler: s.Handler(), ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16384}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-stop
		s.Close()
		ctx, c := context.WithTimeout(context.Background(), 5*time.Second)
		defer c()
		_ = h.Shutdown(ctx)
	}()
	fmt.Println("Arena room server:", *public)
	if e = h.ListenAndServe(); e != nil && e != http.ErrServerClosed {
		log.Fatal(e)
	}
}
