package server

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/klauspost/compress/zstd"
)

// decodeRequestBody 按 Content-Encoding 解压入站请求体（目前只支持 zstd）。
// 多段编码（如 "zstd, zstd"）按逆序解；identity / 空串原样返回。
// limit 为解压后允许的最大字节数（与 max_payload_bytes 同口径），防解压炸弹。
func decodeRequestBody(raw []byte, enc string, limit int64) ([]byte, *bodyReadError) {
	enc = strings.ToLower(strings.TrimSpace(enc))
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
			return nil, &bodyReadError{Status: http.StatusUnsupportedMediaType,
				Msg: fmt.Sprintf("unsupported Content-Encoding %q, supported: zstd", e)}
		}
		dec, derr := zstdDecode(out, limit)
		if derr != nil {
			return nil, derr
		}
		out = dec
	}
	return out, nil
}

// zstdDecode 解压 zstd 请求体：限制解压窗口 / 解码内存 / 解压后字节数。
func zstdDecode(src []byte, limit int64) ([]byte, *bodyReadError) {
	zr, err := zstd.NewReader(bytes.NewReader(src),
		zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderLowmem(true),
		zstd.WithDecoderMaxWindow(64<<20),
		zstd.WithDecoderMaxMemory(uint64(limit)+(64<<20)),
	)
	if err != nil {
		return nil, &bodyReadError{Msg: "zstd decode failed: " + err.Error()}
	}
	defer zr.Close()
	out, err := io.ReadAll(io.LimitReader(zr, limit+1))
	if err != nil {
		return nil, &bodyReadError{Msg: "zstd decode failed: " + err.Error()}
	}
	if int64(len(out)) > limit {
		return nil, &bodyReadError{TooLarge: true, Limit: limit,
			Msg: fmt.Sprintf("decompressed request body exceeds %d bytes limit", limit)}
	}
	return out, nil
}
