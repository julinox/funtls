package ciphersuites

import (
	"crypto/aes"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/x509"
	"fmt"

	"github.com/julinox/funtls/tlssl"
	"github.com/julinox/funtls/tlssl/names"
	stt "github.com/julinox/funtls/tlssl/suite"
)

type x0035 struct {
	*stt.SuiteEnv
}

func RsaAes256CbcSha(env *stt.SuiteEnv) (stt.Suite, error) {

	var cNames []string
	var newSuite x0035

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
		if len(chain) == 0 || !rsaCertCheck(chain[0]) {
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

func (x *x0035) ID() uint16 {
	return 0x0035
}

func (x *x0035) Name() string {
	return stt.CipherSuiteNames[x.ID()]
}

func (x *x0035) Info() *stt.SuiteInfo {

	return &stt.SuiteInfo{
		Mac:         names.MAC_HMAC,
		CipherMode:  names.CMODE_CBC,
		Hash:        names.HASH_SHA1,
		HashSize:    sha1.Size,
		Cipher:      names.CIPHER_AES,
		KeySize:     32,
		KeySizeHMAC: 20,
		IVSize:      aes.BlockSize,
		Auth:        names.SIG_RSA,
		KeyExchange: names.KX_RSA,
	}
}

func (x *x0035) ProtectRec(d, s []byte, c uint8, p *stt.Spec) ([]byte, error) {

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

func (x *x0035) UnprotectRec(dst, src []byte, sp *stt.Spec) ([]byte, error) {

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

func (x *x0035) NewCipherAEAD(key []byte, seed bool) (*stt.AncAEAD, error) {
	return nil, fmt.Errorf("Suite '%v' is not AEAD", x.Name())
}

func (x *x0035) MacMe(data, hashKey []byte) ([]byte, error) {

	if len(hashKey) != x.Info().KeySizeHMAC {
		return nil, fmt.Errorf("invalid key size(%v)", x.Name())
	}

	hmacHash := hmac.New(sha1.New, hashKey)
	hmacHash.Write(data)
	return hmacHash.Sum(nil), nil
}

func (x *x0035) CertMe(ct *stt.CertCriteria) *stt.CertSelection {

	var selecto stt.CertSelection

	if ct == nil {
		return nil
	}

	for _, fp := range x.RelatedCerts {
		chain := x.Pki.Get(fp)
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

		selecto.Fingerprint = fp
		break
	}

	return &selecto
}
