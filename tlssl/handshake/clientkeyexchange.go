package handshake

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"fmt"

	"github.com/julinox/funtls/tlssl"
	"github.com/julinox/funtls/tlssl/names"
)

const _PMS_RSA_SIZE_ = 48

type xClientKeyExchange struct {
	stateBasicInfo
	tCtx *tlssl.TLSContext
}

func NewClientKeyExchange(actx *AllContexts) ClientKeyExchange {

	var newX xClientKeyExchange

	if actx == nil || actx.Tctx == nil || actx.Hctx == nil {
		return nil
	}

	newX.ctx = actx.Hctx
	newX.tCtx = actx.Tctx
	return &newX
}

func (x *xClientKeyExchange) Name() string {
	return "_ClientKeyExchange_"
}

func (x *xClientKeyExchange) Next() (int, error) {
	return x.nextState, x.Handle()
}

func (x *xClientKeyExchange) Handle() error {

	var err error

	x.tCtx.Lg.Tracef("Running state: %v", x.Name())
	x.tCtx.Lg.Debugf("Running state: %v", x.Name())
	kBuff := x.ctx.GetBuffer(CLIENTKEYEXCHANGE)
	if kBuff == nil {
		return fmt.Errorf("nil ClientKeyExchange buffer(%v)", x.Name())
	}

	// Remove TLS Header
	hh := tlssl.TLSHeadHandShake(kBuff[tlssl.TLS_HEADER_SIZE:])
	if hh == nil {
		return fmt.Errorf("nil TLSHeaderHandShake object(%v)", x.Name())
	}

	if hh.HandshakeType != tlssl.HandshakeTypeClientKeyExchange {
		return fmt.Errorf("invalid HandshakeType(%v)", x.Name())
	}

	if hh.Len != len(kBuff[tlssl.TLS_HEADER_SIZE+tlssl.TLS_HANDSHAKE_SIZE:]) {
		return fmt.Errorf("invalid HandshakeLen(%v)", x.Name())
	}

	// Parse the coded pre master secret from the client key exchange message
	aux := tlssl.TLS_HEADER_SIZE + tlssl.TLS_HANDSHAKE_SIZE
	if len(kBuff[aux:]) < 2 {
		return fmt.Errorf("PreMasterSecreto no content(%v)", x.Name())
	}

	pms, err := x.preMasterSecret(kBuff[aux:])
	if err != nil {
		return fmt.Errorf("%v: %v", x.Name(), err)
	}

	x.ctx.SetBuffer(PREMASTERSECRET, pms)
	x.ctx.AppendOrder(CLIENTKEYEXCHANGE)
	if x.tCtx.OptClientAuth {
		x.nextState = CERTIFICATEVERIFY
	} else {
		x.nextState = CHANGECIPHERSPEC
	}

	return nil
}

// Calculate the pre master secret
func (x *xClientKeyExchange) preMasterSecret(buff []byte) ([]byte, error) {

	cs := x.tCtx.TLSSuite.GetSuite(x.ctx.GetCipherSuite())
	if cs == nil {
		return nil, fmt.Errorf("cipher suite get err(%v)", x.Name())
	}

	switch cs.Info().KeyExchange {
	case names.KX_RSA:
		return x.pmsRSA(buff)

	case names.KX_DHE:
		return x.pmsDHE(buff)

	case names.KX_ECDHE:
		return x.pmsECDHE(buff)
	}

	return nil, fmt.Errorf("key exchange not implemented yet(%v)", x.Name())
}

func (x *xClientKeyExchange) pmsRSA(buff []byte) ([]byte, error) {

	pmsLen := uint16(buff[0])<<8 | uint16(buff[1])
	if int(pmsLen) != len(buff[2:]) {
		return nil, fmt.Errorf("PreMasterSecreto len unmatched")
	}

	privateKey := x.tCtx.CertPKI.GetPrivateKey(x.ctx.GetCertFingerprint())
	if privateKey == nil {
		return nil, fmt.Errorf("cert's private key not found(%v)", x.Name())
	}

	pms, err := decodeRSA(buff[2:], privateKey)
	if err != nil {
		return nil, fmt.Errorf("%v(%v)", err.Error(), x.Name())
	}

	// PMS (unciphered) is always 48 bytes for RSA
	if len(pms) != _PMS_RSA_SIZE_ {
		return nil, fmt.Errorf("invalid pre master secret len(%v)", x.Name())
	}

	return pms, nil
}

func (x *xClientKeyExchange) pmsDHE(buff []byte) ([]byte, error) {

	if x.tCtx.OptClientAuth {
		return nil, fmt.Errorf("client certificate not implemented...yet?")
	}

	if len(buff) < 3 {
		return nil, fmt.Errorf("DHE client-params invalid sz")
	}

	pubSz := uint16(buff[0])<<8 | uint16(buff[1])
	if len(buff[2:]) != int(pubSz) {
		return nil, fmt.Errorf("DHE client-params mismatch sz")
	}

	keyEx := x.ctx.GetKeyExchange()
	if keyEx == nil {
		return nil, fmt.Errorf("DHE could not fetch key-exchange interface")
	}

	pms, err := keyEx.SharedSecret(buff[2:])
	if err != nil {
		return nil, fmt.Errorf("DHE shared secret err '%v'", err)
	}

	//fmt.Printf("PMS? %x\n", pms)
	return pms, nil
	return nil, fmt.Errorf("key exchange DHE not implemented yet")
}

func (x *xClientKeyExchange) pmsECDHE(buff []byte) ([]byte, error) {

	/*
		pmsLen := buff[0]
		if int(pmsLen) != len(buff[1:]) {
			return nil, fmt.Errorf("PreMasterSecreto len unmatched")
		}

		kxPms := x.ctx.GetSkeParams()
		if kxPms == nil {
			return nil, fmt.Errorf("nil ske parameters from ctx")
		}

		// pubkey len is 1 byte for ECDHE
		pubRemote, err := kxPms.CurveParams.Curva.NewPublicKey(buff[1:])
		if err != nil {
			return nil, err
		}

		pms, err := kxPms.CurveParams.Private.ECDH(pubRemote)
		if err != nil {
			return nil, err
		}

		return pms, nil
	*/

	return nil, fmt.Errorf("key exchange ECDHE not implemented yet")
}

func decodeRSA(data []byte, key crypto.PrivateKey) ([]byte, error) {

	// Decode the data
	rsaPkey, ok := key.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("invalid private key")
	}

	decrypted, err := rsa.DecryptPKCS1v15(rand.Reader, rsaPkey, data)
	if err != nil {
		return nil, fmt.Errorf("decryption error: %v", err)
	}

	return decrypted, nil
}
