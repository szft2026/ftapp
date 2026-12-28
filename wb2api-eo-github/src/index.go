package main

// index.go EO Cloud Functions 入口（Handler 模式）。
//
// 文件名 index.go → 平台生成 catch-all 路由 ^/(.*)$，任意路径都进 Handler，
// r.URL.Path 原样。所以客户端 base_url = https://<domain>/v1，没有前缀。
//
// 本地调试：go run -tags dev ./cloud-functions

import (
	"net/http"
	"sync"
)

var (
	initOnce sync.Once
	gwGlobal *gateway
)

func initGateway() {
	cfg := LoadConfig()
	gwGlobal = newGateway(cfg, openStore(cfg))
}

// Handler EO 函数入口（http.HandlerFunc 签名）。
func Handler(w http.ResponseWriter, r *http.Request) {
	initOnce.Do(initGateway)
	gwGlobal.routes().ServeHTTP(w, r)
}
