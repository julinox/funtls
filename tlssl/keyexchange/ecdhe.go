package keyexchange

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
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

// named curve (1B) + curve id (2B) + pubkey_len (1B)
var _OffsetECLen = 4
var _NamedCurve = 0x03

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

	case names.SECP384R1:
		curva = ecdh.P384()

	case names.SECP521R1:
		curva = ecdh.P521()

	case names.X25519:
		curva = ecdh.X25519()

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

// Format: named_curve (1B) | curve_id (2B) | pubkey_len (1B) | pubkey
func (x *xECDHE) Params() []byte {

	var pms []byte

	pms = append(pms, byte(_NamedCurve))
	pms = binary.BigEndian.AppendUint16(pms, x.group)
	pms = append(pms, 0x00)
	pms = append(pms, x.Public()...)
	pms[_OffsetECLen-1] = byte(len(pms) - _OffsetECLen)
	return pms
}

func (x *xECDHE) SharedSecret(pubkey []byte) ([]byte, error) {

	peer, err := x.pkey.Curve().NewPublicKey(pubkey)
	if err != nil {
		return nil, fmt.Errorf("invalid peer pubkey '%v'", err)
	}

	return x.pkey.ECDH(peer)
}
