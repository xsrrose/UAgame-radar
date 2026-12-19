package main

import (
	"arena-cloud/internal/collector"
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	server := flag.String("server", "https://radar.example.com", "room server HTTPS origin")
	ui := flag.String("ui", "127.0.0.1:17990", "management listener")
	advertise := flag.String("advertise", "http://127.0.0.1:17990", "reachable management/subscription URL")
	device := flag.String("device-ip", "", "OpenWrt: capture only this game device IP")
	captureInterface := flag.String("capture-interface", "br-lan", "OpenWrt: passive TCP/TGCP and allocated UDP capture interface")
	dev := flag.Bool("dev-http", false, "allow local test HTTP server")
	adminToken := flag.String("admin-token", "", "persistent 48-character hexadecimal management token")
	flag.Parse()
	o := collector.Options{Server: *server, Advertise: *advertise, Device: *device, CaptureInterface: *captureInterface, DevHTTP: *dev, AdminToken: *adminToken}
	if e := collector.ValidateOptions(o); e != nil {
		log.Fatal(e)
	}
	c := collector.NewControl(o)
	collector.CleanupOpenWrtRedirect()
	defer c.Close()
	h := &http.Server{Addr: *ui, Handler: c.Handler(), ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16384}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-stop
		c.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		h.Shutdown(ctx)
	}()
	fmt.Println("采集管理页面（保管此管理链接）:", *advertise+"/#admin="+c.Admin)
	fmt.Println("未登录时不会抓包；登录后仅复制 TGCP 会话和服务端确认端口的 UDP。")
	if e := h.ListenAndServe(); e != nil && e != http.ErrServerClosed {
		log.Fatal(e)
	}
}
