package keyexchange

import (
	"crypto/ecdh"
	"crypto/rand"
	"fmt"

	"github.com/julinox/funtls/tlssl/names"
)

/*
ECDHE:
Montgomery (RFC 7748)
- x25519 — 0x001D (29)
- x448 — 0x001E (30)

NIST P-curves (RFC 4492/8422)
- secp256r1 / prime256v1 / P-256 — 0x0017 (23)
- secp384r1 / P-384 — 0x0018 (24)
- secp521r1 / P-521 — 0x0019 (25)
- (deprecadas: secp192r1 0x0013, secp224r1 0x0015)

Koblitz
- secp256k1 — 0x0016 (22) (legacy; casi nunca en TLS)

Golan supported:
- ecdh.P256()
- ecdh.P384()
- ecdh.P521()
- ecdh.X25519()
*/

type xECDHE struct {
	group uint16
	pkey  *ecdh.PrivateKey
}

func ECDHEphemeral(group uint16) (KeyExchange, error) {

	var newKE xECDHE
	var curva ecdh.Curve

	switch group {
	case names.SECP256R1:
		curva = ecdh.P256()

	default:
		return nil, fmt.Errorf("unsupported ECDH group")
	}

	priv, err := curva.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}

	newKE.group = group
	newKE.pkey = priv
	return &newKE, nil
}

func (x *xECDHE) Public() []byte {
	return x.pkey.PublicKey().Bytes()
}

func (x *xECDHE) Params() []byte {

	return nil
}

func (x *xECDHE) SharedSecret([]byte) ([]byte, error) {

	return nil, nil
}
