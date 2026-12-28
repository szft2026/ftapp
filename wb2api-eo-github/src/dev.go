//go:build dev

package main

// dev.go 本地调试入口（构建 tag dev，平台构建时被排除）。
//   go run -tags dev .
// 端口取 WB2_LISTEN（默认 :9000）。

import (
	"log"
	"net/http"
)

func main() {
	initGateway()
	cfg := LoadConfig()
	log.Printf("dev listening on %s (store=%s)", cfg.Listen, gwGlobal.store.Name())
	log.Fatal(http.ListenAndServe(cfg.Listen, gwGlobal.routes()))
}
