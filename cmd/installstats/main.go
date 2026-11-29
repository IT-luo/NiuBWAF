package main

import (
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"niubwaf/internal/installstats"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:9462", "统计服务的本地环回监听地址")
	state := flag.String("state", "./installstats/aggregate.bin", "汇总状态文件路径")
	flag.Parse()
	addr, err := net.ResolveTCPAddr("tcp", *listen)
	if err != nil || !addr.IP.IsLoopback() || addr.Port == 0 {
		log.Fatal("统计服务须绑定环回地址和固定端口，由 HTTPS 反向代理公开所需接口")
	}
	handler, err := installstats.OpenCollector(*state, os.Getenv("NIUBWAF_INSTALL_STATS_TOKEN"))
	if err != nil {
		log.Fatalf("初始化装机统计失败: %v", err)
	}
	server := &http.Server{
		Addr:              addr.String(),
		Handler:           handler,
		ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       15 * time.Second,
		MaxHeaderBytes:    4 << 10,
	}
	log.Printf("装机统计服务监听 %s", server.Addr)
	log.Fatal(server.ListenAndServe())
}
