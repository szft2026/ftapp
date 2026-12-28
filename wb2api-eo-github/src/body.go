package main

// body.go 入站请求体读取：支持 Content-Encoding: zstd 解压。
//
// EO 平台对入站请求体有 6 MiB 硬上限，客户端把大 JSON 用 zstd 压一遍就能进来。
// 解压后大小另设上限（WB2_MAX_DECOMPRESSED_MB，默认 64），防解压炸弹。

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/klauspost/compress/zstd"
)

type inboundBodyError struct {
	Status int
	Code   string
	Msg    string
}

func (e *inboundBodyError) Error() string { return e.Msg }

func maxDecompressedBytes() int64 {
	if v := env("WB2_MAX_DECOMPRESSED_MB", ""); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			return n << 20
		}
	}
	return 64 << 20
}

// readInboundBody 读入请求体，按 Content-Encoding 解压（目前只支持 zstd）。
// 压缩体大小仍受 maxBodyBytes 限制；解压后受 maxDecompressedBytes 限制。
func readInboundBody(r *http.Request) ([]byte, *inboundBodyError) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes()+1))
	if err != nil {
		return nil, &inboundBodyError{Status: 400, Code: "invalid_request", Msg: err.Error()}
	}
	if int64(len(raw)) > maxBodyBytes() {
		return nil, &inboundBodyError{Status: 413, Code: "payload_too_large",
			Msg: fmt.Sprintf("request body exceeds %d bytes limit", maxBodyBytes())}
	}
	enc := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Encoding")))
	if enc == "" || enc == "identity" {
		return raw, nil
	}
	out := raw
	parts := strings.Split(enc, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		e := strings.TrimSpace(parts[i])
		if e == "" || e == "identity" {
			continue
		}
		if e != "zstd" {
			return nil, &inboundBodyError{Status: 415, Code: "unsupported_encoding",
				Msg: fmt.Sprintf("unsupported Content-Encoding %q, supported: zstd", e)}
		}
		dec, derr := zstdDecodeBody(out)
		if derr != nil {
			return nil, derr
		}
		out = dec
	}
	return out, nil
}

// zstdDecodeBody 解压 zstd 请求体，限制解压后大小并限制解码窗口，防解压炸弹。
func zstdDecodeBody(src []byte) ([]byte, *inboundBodyError) {
	limit := maxDecompressedBytes()
	zr, err := zstd.NewReader(bytes.NewReader(src),
		zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderLowmem(true),
		zstd.WithDecoderMaxWindow(64<<20),
		zstd.WithDecoderMaxMemory(uint64(limit)+(64<<20)),
	)
	if err != nil {
		return nil, &inboundBodyError{Status: 400, Code: "invalid_request",
			Msg: "zstd decode failed: " + err.Error()}
	}
	defer zr.Close()
	out, err := io.ReadAll(io.LimitReader(zr, limit+1))
	if err != nil {
		return nil, &inboundBodyError{Status: 400, Code: "invalid_request",
			Msg: "zstd decode failed: " + err.Error()}
	}
	if int64(len(out)) > limit {
		return nil, &inboundBodyError{Status: 413, Code: "payload_too_large",
			Msg: fmt.Sprintf("decompressed request body exceeds %d bytes limit", limit)}
	}
	return out, nil
}
