package ciphersuites

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/x509"
	"fmt"

	"github.com/julinox/funtls/tlssl/names"
	stt "github.com/julinox/funtls/tlssl/suite"
)

type x009E struct {
	*stt.SuiteEnv
	relatedCerts [][]byte
}

func DheRsaAes128GcmSha256(env *stt.SuiteEnv) (stt.Suite, error) {

	var cNames []string
	var newSuite x009E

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

func (x *x009E) ID() uint16 {
	return 0x009E
}

func (x *x009E) Name() string {
	return stt.CipherSuiteNames[x.ID()]
}

func (x *x009E) Info() *stt.SuiteInfo {

	return &stt.SuiteInfo{
		Mac:         names.MAC_NONE,
		CipherMode:  names.CMODE_GCM,
		Hash:        names.HASH_SHA256,
		HashSize:    32,
		Cipher:      names.CIPHER_AES,
		KeySize:     16,
		KeySizeHMAC: 0,
		IVSize:      4,
		Auth:        names.SIG_RSA,
		KeyExchange: names.KX_DHE,
	}
}

// dst, src, conten-type, spec
func (x *x009E) ProtectRec(d, s []byte, c uint8, p *stt.Spec) ([]byte, error) {
	return aesGCMSeal(d, s, c, p)
}

func (x *x009E) UnprotectRec(dst, src []byte, sp *stt.Spec) ([]byte, error) {
	return aesGCMOpen(dst, src, sp)
}

func (x *x009E) NewCipherAEAD(key []byte, seed bool) (*stt.AncAEAD, error) {

	var ancAEAD stt.AncAEAD

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	ancAEAD.Cipher, err = cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	if seed {
		ancAEAD.NSeed, err = GenerateSZRandom(_AESGCM_EXP_NONCE_SZ)
	}

	if err != nil {
		return nil, err
	}

	return &ancAEAD, nil
}

// Seal does not return error but panics, so God help us
func (x *x009E) Cipher(dst, src []byte, sk *stt.SeshKeys) ([]byte, error) {

	if cap(dst) <= len(src)+_AESGCM_TAG_SZ {
		return nil, fmt.Errorf("dst-cap does not meet requiredLen: %v vs %v",
			cap(dst), len(src))
	}

	return sk.AEAD.Seal(dst, sk.IV, src, sk.HKey), nil
}

func (x *x009E) CipherNot(dst, src []byte, sk *stt.SeshKeys) ([]byte, error) {

	var clearText []byte

	if err := x.basicCheck(sk); err != nil {
		return nil, err
	}

	if len(src) < _AESGCM_EXP_NONCE_SZ+_AESGCM_TAG_SZ {
		return nil, fmt.Errorf("record data invalid sz")
	}

	cipherText := src[_AESGCM_EXP_NONCE_SZ:]
	aad := aesGCMOpenAAD(sk.HKey)
	nonce := make([]byte, 0, _AESGCM_IMP_NONCE_SZ+_AESGCM_EXP_NONCE_SZ)
	nonce = append(nonce, sk.IV...)
	nonce = append(nonce, src[:_AESGCM_EXP_NONCE_SZ]...)
	clearText, err := sk.AEAD.Open(dst, nonce, cipherText, aad)
	if err != nil {
		return nil, err
	}

	return clearText, nil
}

func (x *x009E) MacMe(data, hashKey []byte) ([]byte, error) {
	return nil, fmt.Errorf("0x009E Macintosh not implemented")
}

func (x *x009E) HashMe(data []byte) ([]byte, error) {

	if len(data) == 0 {
		return nil, fmt.Errorf("nil/empty data")
	}

	hasher := sha256.New()
	hasher.Write(data)
	return hasher.Sum(nil), nil
}

func (x *x009E) CertMe(ct *stt.CertCriteria) *stt.CertSelection {

	var selecto stt.CertSelection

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

func (x *x009E) basicCheck(sk *stt.SeshKeys) error {

	/*if sk == nil {
		return fmt.Errorf("nil SeshKeys(%v)", x.Name())
	}

	if sk.AEAD == nil {
		return fmt.Errorf("nil AEAD-session(%v)", x.Name())
	}

	if len(sk.IV) != _AES_GCM_IMP_NONCE_SZ {
		return fmt.Errorf("Nonce size differs from required: have '%v' (%v)",
			_AES_GCM_NONCE_SZ, x.Name())
	}

	if len(sk.HKey) != _AES_GCM_AAD_SZ {
		return fmt.Errorf("AAD size differs from required: have '%v' (%v)",
			_AES_GCM_AAD_SZ, x.Name())
	}*/

	return nil
}
