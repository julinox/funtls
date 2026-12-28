# FunTLS

A TLS 1.2 server written from scratch in Go from **RFC 5246** — to understand the
protocol down to the byte, and to show it: handshake, record layer, key
exchange and cipher suites implemented explicitly on top of the standard
library primitives, no `crypto/tls`.

*BTW, the name is a joke: FunTLS = BoringSSL⁻¹ (BoringSSL is Google's C TLS library)*
## Features

- **TLS 1.2 handshake** (RFC 5246), server side
- **6 cipher suites** — see the table below
- **Key exchange:** RSA key transport, ephemeral DHE (FFDHE 2048–8192,
  RFC 7919) and ephemeral ECDHE (P-256, P-384, P-521 and X25519)
- **Record protection:** AES-GCM (AEAD) and AES-CBC with HMAC, in MTE and
  ETM modes (RFC 7366)
- **Signatures:** RSA PKCS#1 v1.5, RSA-PSS, ECDSA and Ed25519
- **Extensions:** `server_name` (SNI), `supported_groups`,
  `signature_algorithms`, `encrypt_then_mac`
- **Certificates:** multiple chains and key types (RSA, ECDSA, Ed25519)
  loaded at once; SNI/SAN matching, EKU and chain signature checks

### Cipher suites

| ID | Cipher suite | Key exchange | Cipher / MAC |
|------|-----------------------------------------------|--------------|--------------------|
| `0x0035` | `TLS_RSA_WITH_AES_256_CBC_SHA` | RSA | AES-256-CBC / HMAC-SHA1 |
| `0x003D` | `TLS_RSA_WITH_AES_256_CBC_SHA256` | RSA | AES-256-CBC / HMAC-SHA256 |
| `0x006B` | `TLS_DHE_RSA_WITH_AES_256_CBC_SHA256` | DHE | AES-256-CBC / HMAC-SHA256 |
| `0x009E` | `TLS_DHE_RSA_WITH_AES_128_GCM_SHA256` | DHE | AES-128-GCM |
| `0xC027` | `TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256` | ECDHE | AES-128-CBC / HMAC-SHA256 |
| `0xC02B` | `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` | ECDHE | AES-128-GCM |

## Configuration

`server.FunTLSCfg`:

| Field | Type | Description |
|-------|------|-------------|
| `ListeningPort` | `string` | TCP port to listen on (default `4433`) |
| `Certos` | `[]*pki.CertPath` | Certificate chain (`ChainPath`) and key (`KeyPath`) pairs to load |
| `Logger` | `*logrus.Logger` | Custom logger; if nil, a default one is created |
| `ForceSuite` | `uint16` | Restrict the server to one cipher suite by ID |
| `DisableETM` | `bool` | Do not offer `encrypt_then_mac` (CBC stays in MTE mode) |
| `BypassEKU` | `bool` | Skip the EKU check (`serverAuth`/`any`) when matching a certificate |

Environment variables:

| Variable | Description |
|----------|-------------|
| `FUNTLS_PORT` | Overrides `ListeningPort` when non-empty |
| `FUNTLS_LOG_LEVEL` | Default logger level: `TRACE`, `DEBUG`, `WARN`, `ERROR (default `INFO`)

With `FUNTLS_LOG_LEVEL=DEBUG` (or `TRACE`) the server also prints the derived
session keys (client/server MAC key, cipher key and IV) — useful to inspect a
handshake.

## Quick start

Requires Go 1.23+.

```bash
go get github.com/julinox/funtls@v1.0.0
```

Generate a test certificate (ECDSA P-256 with `serverAuth` EKU and SAN):

```bash
mkdir -p certs
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout certs/ecdsa-key.pem -out certs/ecdsa-chain.pem -days 365 \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost" \
  -addext "extendedKeyUsage=serverAuth" \
  -addext "keyUsage=digitalSignature"
```

A minimal server, pinned to the ECDSA suite with `ForceSuite`:

```go
package main

import (
	"io"
	"log"
	"net"

	"github.com/julinox/funtls/server"
	pki "github.com/julinox/funtls/tlssl/certpki"
)

func main() {
	srv, err := server.FunTLServe(&server.FunTLSCfg{
		ListeningPort: "4433",
		ForceSuite:    0xC02B, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
		Certos: []*pki.CertPath{
			{
				ChainPath: "certs/ecdsa-chain.pem",
				KeyPath:   "certs/ecdsa-key.pem",
			},
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer srv.Close()

	for {
		conn, err := srv.Accept()
		if err != nil {
			log.Println(err)
			continue
		}
		go func(c net.Conn) {
			defer c.Close()
			io.WriteString(c, "HTTP/1.1 200 OK\r\n"+
				"Content-Length: 2\r\nConnection: close\r\n\r\nok")
		}(conn)
	}
}
```

## Demo

```text
$ openssl s_client -connect localhost:4433 -tls1_2 -cipher ECDHE-ECDSA-AES128-GCM-SHA256
...
Protocol  : TLSv1.2
Cipher    : ECDHE-ECDSA-AES128-GCM-SHA256
Verify return code: 0 (ok)

