package ciphersuites

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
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
		HashSize:    sha256.Size,
		Cipher:      names.CIPHER_AES,
		KeySize:     16,
		KeySizeHMAC: 0,
		IVSize:      4,
		Auth:        names.SIG_RSA,
		KeyExchange: names.KX_DHE,
	}
}

func (x *x009E) CertMe(ct *stt.CertCriteria) *stt.CertSelection {

	var selecto stt.CertSelection

	if ct == nil {
		return nil
	}

	for _, fp := range x.relatedCerts {
		if !cm1(ct, x.Pki.Get(fp)) {
			continue
		}

		// Select SG
		saSupport := x.Pki.GetSaSupport(fp)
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

func (x *x009E) MacMe(data, hashKey []byte) ([]byte, error) {
	return nil, fmt.Errorf("Suite '%v' has AEAD protec-mode", x.Name())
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

func (x *x009E) UnprotectRec(dst, src []byte, sp *stt.Spec) ([]byte, error) {
	return aesGCMOpen(dst, src, sp)
}

// dst, src, content-type, spec
func (x *x009E) ProtectRec(d, s []byte, c uint8, p *stt.Spec) ([]byte, error) {
	return aesGCMSeal(d, s, c, p)
}
