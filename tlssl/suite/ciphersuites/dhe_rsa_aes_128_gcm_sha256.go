package ciphersuites

import (
	"crypto/x509"
	"fmt"

	"github.com/julinox/funtls/tlssl/names"
	"github.com/julinox/funtls/tlssl/suite"
)

type x0x009E struct {
	*suite.SuiteEnv
	relatedCerts [][]byte
}

func DheRsaAes128GcmSha256(env *suite.SuiteEnv) (suite.Suite, error) {

	var cNames []string
	var newSuite x0x009E

	if env == nil || env.Pki == nil {
		return nil, fmt.Errorf("nil env/pki")
	}

	newSuite.SuiteEnv = env
	fingerprints := env.Pki.GetFingerPrints()
	if len(fingerprints) <= 0 {
		return nil, fmt.Errorf("no cert fingerprints found")
	}

	newSuite.relatedCerts = make([][]byte, 0)
	for _, fp := range fingerprints {
		chain := env.Pki.Get(fp)
		if len(chain) == 0 || !rsaCertSignCheck(chain[0]) {
			continue
		}

		newSuite.relatedCerts = append(newSuite.relatedCerts, fp)
		cNames = append(cNames, chain[0].Subject.CommonName)
	}

	if len(newSuite.relatedCerts) == 0 {
		return nil, fmt.Errorf("no cert match")
	}

	return &newSuite, nil
}

func (x *x0x009E) ID() uint16 {
	return 0x009E
}

func (x *x0x009E) Name() string {
	return suite.CipherSuiteNames[x.ID()]
}

func (x *x0x009E) Info() *suite.SuiteInfo {

	return &suite.SuiteInfo{
		Mac:         names.MAC_HMAC,
		CipherMode:  names.CIPHER_AEAD,
		Hash:        names.HASH_SHA256,
		HashSize:    32,
		Cipher:      names.CIPHER_AES,
		KeySize:     16,
		KeySizeHMAC: 32,
		IVSize:      12,
		Auth:        names.SIG_RSA,
		KeyExchange: names.KX_DHE,
	}
}

func (x *x0x009E) Cipher(dst, src []byte, sk *suite.SeshKeys) ([]byte, error) {

	if err := x.basicCheck(sk); err != nil {
		return nil, err
	}

	// Seal does not return error but panics, so God help us
	return sk.AEAD.Seal(dst, sk.IV, src, sk.HKey), nil
}

func (x *x0x009E) CipherNot(dst, src []byte, sk *suite.SeshKeys) ([]byte, error) {

	if err := x.basicCheck(sk); err != nil {
		return nil, err
	}

	return sk.AEAD.Open(dst, sk.IV, src, sk.HKey)
}

func (x *x0x009E) MacMe(data, hashKey []byte) ([]byte, error) {
	return nil, fmt.Errorf("0x009E Macintosh not implemented")
}

func (x *x0x009E) HashMe(data []byte) ([]byte, error) {
	return nil, fmt.Errorf("0x009E HashMe not implemented")
}

func (x *x0x009E) CertMe(ct *suite.CertCriteria) *suite.CertSelection {

	var selecto suite.CertSelection

	if ct == nil {
		return nil
	}

	for _, fp := range x.relatedCerts {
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

func (x *x0x009E) basicCheck(sk *suite.SeshKeys) error {

	if sk == nil {
		return fmt.Errorf("nil SeshKeys(%v)", x.Name())
	}

	if sk.AEAD == nil {
		return fmt.Errorf("nil AEAD-session(%v)", x.Name())
	}

	if len(sk.IV) != sk.AEAD.NonceSize() {
		return fmt.Errorf("Nonce size differs from required: have '%v' (%v)",
			_AES_GCM_NONCE_SZ_, x.Name())
	}

	if len(sk.HKey) != _AES_GCM_AAD_SZ_ {
		return fmt.Errorf("AAD size differs from required: have '%v' (%v)",
			_AES_GCM_AAD_SZ_, x.Name())
	}
	return nil
}
