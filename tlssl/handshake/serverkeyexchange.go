package handshake

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"fmt"

	"github.com/julinox/funtls/tlssl"
	kex "github.com/julinox/funtls/tlssl/keyexchange"
	"github.com/julinox/funtls/tlssl/names"
)

type xServerKeyExchange struct {
	stateBasicInfo
	tCtx *tlssl.TLSContext
}

func NewServerKeyExchange(actx *AllContexts) ServerKeyExchange {

	var newX xServerKeyExchange

	if actx == nil || actx.Tctx == nil || actx.Hctx == nil {
		return nil
	}

	newX.ctx = actx.Hctx
	newX.tCtx = actx.Tctx
	return &newX
}

func (x *xServerKeyExchange) Name() string {
	return "_ServerKeyExchange_"
}

func (x *xServerKeyExchange) Next() (int, error) {
	return x.nextState, x.Handle()
}

func (x *xServerKeyExchange) Handle() error {

	var err error
	var keyEx kex.KeyExchange

	x.tCtx.Lg.Tracef("Running state: %v", x.Name())
	x.tCtx.Lg.Debugf("Running state: %v", x.Name())

	cipherSuite := x.tCtx.TLSSuite.GetSuite(x.ctx.GetCipherSuite())
	if cipherSuite == nil {
		return fmt.Errorf("%v: nil ciphersuite", x.Name())
	}

	switch cipherSuite.Info().KeyExchange {
	case names.KX_DHE:
		keyEx, err = kex.DHEphemeral(x.ctx.GetGroup())

	case names.KX_ECDHE:
		keyEx, err = kex.ECDHEphemeral(x.ctx.GetGroup())

	default:
		return fmt.Errorf("%v: invalidad key exchange method", x.Name())
	}

	if err != nil {
		return fmt.Errorf("%v: %v", x.Name(), err)
	}

	if keyEx == nil {
		return fmt.Errorf("%v: nil key exchange interface", x.Name())
	}

	kxParams := keyEx.Params()
	signBuff, err := x.signature(kxParams)
	if err != nil {
		return fmt.Errorf("%v: %v", x.Name(), err)
	}

	buffer := append(kxParams, signBuff...)
	hd := tlssl.TLSHeadsHandShakePacket(tlssl.HandshakeTypeServerKeyExchange,
		len(kxParams)+len(signBuff))

	x.ctx.SetKeyExchange(keyEx)
	x.ctx.SetBuffer(SERVERKEYEXCHANGE, append(hd, buffer...))
	x.ctx.AppendOrder(SERVERKEYEXCHANGE)
	if x.tCtx.OptClientAuth {
		x.nextState = CERTIFICATEREQUEST
	} else {
		x.nextState = SERVERHELLODONE
	}

	return nil
}

func (x *xServerKeyExchange) signature(kxParams []byte) ([]byte, error) {

	var err error
	var digest []byte

	signer := x.tCtx.CertPKI.GetSigner(x.ctx.GetCertFingerprint())
	if signer == nil {
		return nil, fmt.Errorf("nil certificate signer")
	}

	sa := x.ctx.GetSignatureAlgorithm()
	hashFn := kex.HashFN(sa)
	switch sa {
	case names.ED25519, names.ED448:
		digest = append(digest, x.ctx.GetBuffer(CLIENTRANDOM)...)
		digest = append(digest, x.ctx.GetBuffer(SERVERRANDOM)...)
		digest = append(digest, kxParams...)

	default:
		digest, err = x.hash(kxParams, hashFn)
	}

	if err != nil {
		return nil, fmt.Errorf("signature hashing failed '%v'", err)
	}

	signed, err := signer.Sign(rand.Reader, digest, signOpts(sa, hashFn))
	if err != nil {
		return nil, fmt.Errorf("signature failed: %v", err)
	}

	return x.wire(signed, sa), nil
}

func (x *xServerKeyExchange) hash(kxp []byte, fn crypto.Hash) ([]byte, error) {

	if kxp == nil {
		return nil, fmt.Errorf("nil kx-params")
	}

	if fn == 0 || !fn.Available() {
		return nil, fmt.Errorf("hash-fn unknow/unavailable")
	}

	cliRandom := x.ctx.GetBuffer(CLIENTRANDOM)
	srvRandom := x.ctx.GetBuffer(SERVERRANDOM)
	if len(cliRandom) != 32 || len(srvRandom) != 32 {
		return nil, fmt.Errorf("invalid cli/srv random len")
	}

	hh := fn.New()
	hh.Write(cliRandom)
	hh.Write(srvRandom)
	hh.Write(kxp)
	return hh.Sum(nil), nil
}

func (x *xServerKeyExchange) wire(payload []byte, sa uint16) []byte {

	var signature []byte

	// 2 bytes for signature-hash algorithm (i.e. 0x0401=RSA_PKCS1_SHA256)
	// 2 bytes for signature len
	signature = make([]byte, 2+2+len(payload))
	binary.BigEndian.PutUint16(signature, sa)
	binary.BigEndian.PutUint16(signature[2:], uint16(len(payload)))
	copy(signature[4:], payload)
	return signature
}

func signOpts(sa uint16, hfn crypto.Hash) crypto.SignerOpts {

	switch sa {
	case names.RSA_PKCS1_SHA256,
		names.RSA_PKCS1_SHA384,
		names.RSA_PKCS1_SHA512,
		names.ECDSA_SECP256R1_SHA256,
		names.ECDSA_SECP384R1_SHA384,
		names.ECDSA_SECP521R1_SHA512,
		names.ED25519,
		names.ED448:
		return hfn

	case names.RSA_PSS_RSAE_SHA256,
		names.RSA_PSS_RSAE_SHA384,
		names.RSA_PSS_RSAE_SHA512:
		return &rsa.PSSOptions{
			SaltLength: rsa.PSSSaltLengthEqualsHash,
			Hash:       hfn,
		}
	}

	return nil
}
