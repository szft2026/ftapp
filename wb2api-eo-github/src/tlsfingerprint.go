package main

// tlsfingerprint.go 出站 TLS ClientHello 指纹复刻（Node 22 / OpenSSL 3.x）。
// 照抄原项目 internal/upstream/tlsfingerprint.go，零逻辑改动。
//
// 真机证据（2026-11-01 抓包）：
//
//	国内 www.workbuddy.cn   JA3 71dc8c533dd919ae9f4963224a4ba8fd
//	国际 www.workbuddy.ai   JA3 71dc8c533dd919ae9f4963224a4ba8fd
//	                        JA4 t13d0a1200_5d04281c6031_b76c5ee2507d
//
// 两版完全同值——一套 spec 覆盖 CN 与 GL。
// 关键前提：官方 chat 走 Node 主进程，ClientHello **不带 ALPN**（与禁 h2 一致）。

import (
	"crypto/tls"
	"fmt"
	"strings"

	utls "github.com/refraction-networking/utls"
)

const (
	TLSFingerprintNode = "node"
	TLSFingerprintGo   = "go"
)

const (
	OfficialJA3MD5 = "71dc8c533dd919ae9f4963224a4ba8fd"
	OfficialJA3    = "771," +
		"4865-4866-4867-49199-49195-49200-49196-49191-52393-52392-49161-49171-49162-49172-156-157-47-53," +
		"0-23-65281-10-11-35-13-51-45-43," +
		"29-23-24," +
		"0"
	OfficialJA4 = "t13d0a1200_5d04281c6031_b76c5ee2507d"
)

// officialCipherSuites 官方 18 个 cipher，顺序即真机顺序（TLS1.3 三套件排最前）。
var officialCipherSuites = []uint16{
	tls.TLS_AES_128_GCM_SHA256,                        // 0x1301
	tls.TLS_AES_256_GCM_SHA384,                        // 0x1302
	tls.TLS_CHACHA20_POLY1305_SHA256,                  // 0x1303
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,         // 0xc02f
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,       // 0xc02b
	tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,         // 0xc030
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,       // 0xc02c
	tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,         // 0xc027
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, // 0xcca9
	tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,   // 0xcca8
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,          // 0xc009
	tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,            // 0xc013
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,          // 0xc00a
	tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,            // 0xc014
	tls.TLS_RSA_WITH_AES_128_GCM_SHA256,               // 0x009c
	tls.TLS_RSA_WITH_AES_256_GCM_SHA384,               // 0x009d
	tls.TLS_RSA_WITH_AES_128_CBC_SHA,                  // 0x002f
	tls.TLS_RSA_WITH_AES_256_CBC_SHA,                  // 0x0035
}

// officialSigAlgs 官方 signature_algorithms 9 项（JA4 第三段由它决定，逐字节照抄）。
var officialSigAlgs = []utls.SignatureScheme{
	0x0403, // ecdsa_secp256r1_sha256
	0x0804, // rsa_pss_rsae_sha256
	0x0401, // rsa_pkcs1_sha256
	0x0503, // ecdsa_secp384r1_sha384
	0x0805, // rsa_pss_rsae_sha384
	0x0501, // rsa_pkcs1_sha384
	0x0806, // rsa_pss_rsae_sha512
	0x0601, // rsa_pkcs1_sha512
	0x0201, // rsa_pkcs1_sha1
}

// officialHelloSpec 复刻官方 ClientHello：扩展顺序即真机顺序，
// 顺序错 JA3 的扩展段就对不上（JA3 用出现序，JA4 用排序后）。
func officialHelloSpec() *utls.ClientHelloSpec {
	return &utls.ClientHelloSpec{
		TLSVersMin:         tls.VersionTLS12,
		TLSVersMax:         tls.VersionTLS13,
		CipherSuites:       officialCipherSuites,
		CompressionMethods: []byte{0},
		Extensions: []utls.TLSExtension{
			&utls.SNIExtension{},                      // 0
			&utls.UtlsExtendedMasterSecretExtension{}, // 23
			&utls.RenegotiationInfoExtension{Renegotiation: utls.RenegotiateOnceAsClient}, // 65281
			&utls.SupportedCurvesExtension{Curves: []utls.CurveID{
				utls.X25519,    // 29
				utls.CurveP256, // 23
				utls.CurveP384, // 24
			}}, // 10
			&utls.SupportedPointsExtension{SupportedPoints: []byte{0}},                        // 11
			&utls.SessionTicketExtension{},                                                    // 35
			&utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: officialSigAlgs}, // 13
			&utls.KeyShareExtension{KeyShares: []utls.KeyShare{
				{Group: utls.X25519},
			}}, // 51
			&utls.PSKKeyExchangeModesExtension{Modes: []uint8{utls.PskModeDHE}}, // 45
			&utls.SupportedVersionsExtension{Versions: []uint16{
				tls.VersionTLS13,
				tls.VersionTLS12,
			}}, // 43
		},
	}
}

func useNodeFingerprint(fp string) bool {
	return strings.ToLower(strings.TrimSpace(fp)) != TLSFingerprintGo
}

func validateTLSFingerprint(fp string) (string, error) {
	switch v := strings.ToLower(strings.TrimSpace(fp)); v {
	case "", TLSFingerprintNode:
		return TLSFingerprintNode, nil
	case TLSFingerprintGo:
		return TLSFingerprintGo, nil
	default:
		return "", fmt.Errorf("WB2_TLS_FINGERPRINT 取值 %q 无效（可选 node / go）", fp)
	}
}
