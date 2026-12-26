package ciphersuites

import (
	"crypto/aes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"fmt"

	"github.com/julinox/funtls/tlssl"
	"github.com/julinox/funtls/tlssl/names"
	stt "github.com/julinox/funtls/tlssl/suite"
)

type xC027 struct {
	*stt.SuiteEnv
}

func EcdheRsaAes128CbcSha256(env *stt.SuiteEnv) (stt.Suite, error) {

	var newSuite xC027
	var cNames []string

	if env == nil || env.Pki == nil {
		return nil, fmt.Errorf("nil env/pki")
	}

	newSuite.SuiteEnv = env
	fingerprints := env.Pki.GetFingerPrints()
	if len(fingerprints) <= 0 {
		return nil, fmt.Errorf("no cert fingerprints found")
	}

	newSuite.RelatedCerts = make([][]byte, 0)
	for _, fp := range fingerprints {
		chain := env.Pki.Get(fp)
		if len(chain) == 0 || !rsaCertSignCheck(chain[0]) {
			continue
		}

		newSuite.RelatedCerts = append(newSuite.RelatedCerts, fp)
		cNames = append(cNames, chain[0].Subject.CommonName)
	}

	if len(newSuite.RelatedCerts) == 0 {
		return nil, fmt.Errorf("no cert match")
	}

	return &newSuite, nil
}

func (x *xC027) ID() uint16 {
	return 0xC027
}

func (x *xC027) Name() string {
	return stt.CipherSuiteNames[x.ID()]
}

func (x *xC027) Info() *stt.SuiteInfo {

	return &stt.SuiteInfo{
		Mac:         names.MAC_HMAC,
		CipherMode:  names.CMODE_CBC,
		Hash:        names.HASH_SHA256,
		HashSize:    sha256.Size,
		Cipher:      names.CIPHER_AES,
		KeySize:     16,
		KeySizeHMAC: 32,
		IVSize:      aes.BlockSize,
		Auth:        names.SIG_RSA,
		KeyExchange: names.KX_ECDHE,
	}
}

func (x *xC027) CertMe(ct *stt.CertCriteria) *stt.CertSelection {

	var selecto stt.CertSelection

	if ct == nil {
		return nil
	}

	for _, fp := range x.RelatedCerts {
		chain := x.Pki.Get(fp)
		saSupport := x.Pki.GetSaSupport(fp)
		if len(chain) <= 0 {
			continue
		}

		if !checkEKU(chain[0].ExtKeyUsage, x509.ExtKeyUsageAny) &&
			!checkEKU(chain[0].ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
			continue
		}

		if !matchSniSan(ct.Sni, chain[0].DNSNames,
			chain[0].Subject.CommonName) {
			continue
		}

		if err := validateChainSignatures(chain, ct.SA); err != nil {
			continue
		}

		// Select SG
		auxSG := selectSG(ct.SG, x.Info().KeyExchange)
		if auxSG == 0 {
			continue
		}

		// Select SA
		auxSA := selectSA(ct.SA, x.Info().Auth, saSupport)
		if auxSA == 0 {
			continue
		}

		selecto.Group = auxSG
		selecto.SignatureAlgorithm = auxSA
		selecto.Fingerprint = fp
		break
	}

	if len(selecto.Fingerprint) == 0 {
		return nil
	}

	return &selecto
}

func (x *xC027) MacMe(data, hashKey []byte) ([]byte, error) {

	if len(hashKey) != x.Info().KeySizeHMAC {
		return nil, fmt.Errorf("invalid hash key size (%v)", x.Name())
	}

	hmacHash := hmac.New(sha256.New, hashKey)
	hmacHash.Write(data)
	return hmacHash.Sum(nil), nil
}

func (x *xC027) NewCipherAEAD(key []byte, seed bool) (*stt.AncAEAD, error) {
	return nil, fmt.Errorf("Suite '%v' is not AEAD", x.Name())
}

func (x *xC027) UnprotectRec(dst, src []byte, sp *stt.Spec) ([]byte, error) {

	helper := &csHelper{
		csuite: x,
		spec:   sp,
	}

	switch sp.ProtecMode {
	case tlssl.PMODE_ETM:
		return aesCBCDecryptETM(dst, src, helper)
	case tlssl.PMODE_MTE:
		return aesCBCDecryptMTE(dst, src, helper)
	}

	return nil, fmt.Errorf("unknow protec mode: %v", x.Name())
}

func (x *xC027) ProtectRec(d, s []byte, c uint8, p *stt.Spec) ([]byte, error) {

	helper := &csHelper{
		csuite:      x,
		spec:        p,
		contentType: c,
	}

	switch p.ProtecMode {
	case tlssl.PMODE_ETM:
		return aesCBCEncryptETM(d, s, helper)
	case tlssl.PMODE_MTE:
		return aesCBCEncryptMTE(d, s, helper)
	}

	return nil, fmt.Errorf("unknow protec mode: %v", x.Name())
}
