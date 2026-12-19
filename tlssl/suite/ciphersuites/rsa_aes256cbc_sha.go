package ciphersuites

import (
	"crypto/aes"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/x509"
	"fmt"

	"github.com/julinox/funtls/tlssl/names"
	"github.com/julinox/funtls/tlssl/suite"
)

type x0035 struct {
	*suite.SuiteEnv
	relatedCerts [][]byte
}

func RsaAes256CbcSha(env *suite.SuiteEnv) (suite.Suite, error) {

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

	newSuite.relatedCerts = make([][]byte, 0)
	for _, fp := range fingerprints {
		chain := env.Pki.Get(fp)
		if len(chain) == 0 || !rsaCertCheck(chain[0]) {
			continue
		}

		newSuite.relatedCerts = append(newSuite.relatedCerts, fp)
		cNames = append(cNames, chain[0].Subject.CommonName)
	}

	if len(newSuite.relatedCerts) == 0 {
		return nil, fmt.Errorf("no cert match")
	}

	fmt.Println("REGISTRA???")
	return &newSuite, nil
}

func (x *x0035) ID() uint16 {
	return 0x0035
}

func (x *x0035) Name() string {
	return suite.CipherSuiteNames[x.ID()]
}

func (x *x0035) Info() *suite.SuiteInfo {

	return &suite.SuiteInfo{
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

func (x *x0035) UnprotectRec(dst, src []byte, sp *suite.Spec) ([]byte, error) {

	return nil, fmt.Errorf("Unprotect WIP: %v", x.Name())
}

func (x *x0035) ProtectRec(dst, src []byte, ct uint8, cs *suite.Spec) ([]byte, error) {

	return nil, fmt.Errorf("Protect WIP: %v", x.Name())
}

func (x *x0035) NewCipherAEAD(key []byte, seed bool) (*suite.AncAEAD, error) {
	return nil, fmt.Errorf("Suite '%v' is not AEAD", x.Name())
}

func (x *x0035) Cipher(dst []byte, src []byte, sk *suite.SeshKeys) ([]byte, error) {

	var err error

	err = x.basicCheck(sk)
	if err != nil {
		return nil, err
	}

	return aesCBCEncrypt(dst, src, sk.Key, sk.IV)
}

func (x *x0035) CipherNot(dst, src []byte, sk *suite.SeshKeys) ([]byte, error) {

	if err := x.basicCheck(sk); err != nil {
		return nil, err
	}

	return aesCBCDecrypt(dst, src, sk.Key, sk.IV)
}

func (x *x0035) MacMe(data, hashKey []byte) ([]byte, error) {

	if len(hashKey) != x.Info().KeySizeHMAC {
		return nil, fmt.Errorf("invalid key size(%v)", x.Name())
	}

	hmacHash := hmac.New(sha1.New, hashKey)
	hmacHash.Write(data)
	return hmacHash.Sum(nil), nil
}

func (x *x0035) HashMe(data []byte) ([]byte, error) {

	if len(data) == 0 {
		return nil, fmt.Errorf("nil/empty data(%v)", x.Name())
	}

	hash := sha1.New()
	hash.Write(data)
	return hash.Sum(nil), nil
}

func (x *x0035) CertMe(ct *suite.CertCriteria) *suite.CertSelection {

	var selecto suite.CertSelection

	if ct == nil {
		return nil
	}

	for _, fp := range x.relatedCerts {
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

func (x *x0035) basicCheck(sk *suite.SeshKeys) error {

	if sk == nil {
		return fmt.Errorf("nil SeshKeys(%v)", x.Name())
	}

	if len(sk.Key) != x.Info().KeySize {
		return fmt.Errorf("invalid key size(%v)", x.Name())
	}

	//if len(cc.IV) != aes.BlockSize {
	if len(sk.IV) != x.Info().IVSize {
		return fmt.Errorf("invalid IV size(%v)", x.Name())
	}

	return nil
}
