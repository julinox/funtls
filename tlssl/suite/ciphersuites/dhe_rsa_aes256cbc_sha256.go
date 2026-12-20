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

type x006B struct {
	*stt.SuiteEnv
}

func DheRsaAes256CbcSha256(env *stt.SuiteEnv) (stt.Suite, error) {

	var cNames []string
	var newSuite x006B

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

func (x *x006B) ID() uint16 {
	return 0x006B
}

func (x *x006B) Name() string {
	return stt.CipherSuiteNames[x.ID()]
}

func (x *x006B) Info() *stt.SuiteInfo {

	return &stt.SuiteInfo{
		Mac:         names.MAC_HMAC,
		CipherMode:  names.CMODE_CBC,
		Hash:        names.HASH_SHA256,
		HashSize:    sha256.Size,
		Cipher:      names.CIPHER_AES,
		KeySize:     32,
		KeySizeHMAC: 32,
		IVSize:      aes.BlockSize,
		Auth:        names.SIG_RSA,
		KeyExchange: names.KX_DHE,
	}
}

// dst, src, content-type, spec
func (x *x006B) ProtectRec(d, s []byte, c uint8, p *stt.Spec) ([]byte, error) {

	fmt.Printf("Modo: %v\n", tlssl.SpecPMode[p.ProtecMode])
	return nil, fmt.Errorf("Protect WIP: %v", x.Name())
}

func (x *x006B) UnprotectRec(dst, src []byte, sp *stt.Spec) ([]byte, error) {

	/*buf := []byte{
		0x17, 0x03, 0x03, 0x00, 0x30,
		0x0B, 0x0B, 0x0B, 0x0B, 0x0B, 0x0B, 0x0B, 0x0B,
		0x0B, 0x0B, 0x0B, 0x0B, 0x0B, 0x0B, 0x0B, 0x0B,
		0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C,
		0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C,
		0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C,
		0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C,
	}*/

	helper := &csHelper{
		csuite: x,
		spec:   sp,
	}

	if sp.ProtecMode == tlssl.PMODE_ETM {
		return aesCBCDecryptETM(dst, src, helper)
	}

	return nil, fmt.Errorf("Unprotect WIP: %v", x.Name())
}

func (x *x006B) NewCipherAEAD(key []byte, seed bool) (*stt.AncAEAD, error) {
	return nil, fmt.Errorf("Suite '%v' is not AEAD", x.Name())
}

func (x *x006B) MacMe(data, hashKey []byte) ([]byte, error) {

	if len(hashKey) != x.Info().KeySizeHMAC {
		return nil, fmt.Errorf("invalid hash key size (%v)", x.Name())
	}

	hmacHash := hmac.New(sha256.New, hashKey)
	hmacHash.Write(data)
	return hmacHash.Sum(nil), nil
}

func (x *x006B) CertMe(ct *stt.CertCriteria) *stt.CertSelection {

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

/*
func (x *x006B) Cipher(dst, src []byte, sk *suite.SeshKeys) ([]byte, error) {

	var err error

	err = x.basicCheck(sk)
	if err != nil {
		return nil, err
	}

	return aesCBCEncrypt(dst, src, sk.Key, sk.IV)
}

func (x *x006B) CipherNot(dst, src []byte, sk *suite.SeshKeys) ([]byte, error) {

	if err := x.basicCheck(sk); err != nil {
		return nil, err
	}

	return aesCBCDecrypt(dst, src, sk.Key, sk.IV)
}

func (x *x006B) HashMe(data []byte) ([]byte, error) {

	if len(data) == 0 {
		return nil, fmt.Errorf("nil/empty data")
	}

	hasher := sha256.New()
	hasher.Write(data)
	return hasher.Sum(nil), nil
}

func (x *x006B) basicCheck(sk *suite.SeshKeys) error {

	if sk == nil {
		return fmt.Errorf("nil SeshKeys(%v)", x.Name())
	}

	if len(sk.Key) != x.Info().KeySize {
		return fmt.Errorf("invalid key size(%v)", x.Name())
	}

	if len(sk.IV) != x.Info().IVSize {
		return fmt.Errorf("invalid IV size(%v)", x.Name())
	}

	return nil
}
*/
