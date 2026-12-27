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

type xC02B struct {
	*stt.SuiteEnv
}

func EcdheEcdsaAes128GcmSha256(env *stt.SuiteEnv) (stt.Suite, error) {

	var newSuite xC02B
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
		if len(chain) == 0 || !ecdsaCertSignCheck(chain[0]) {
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

func (x *xC02B) ID() uint16 {
	return 0xC02B
}

func (x *xC02B) Name() string {
	return stt.CipherSuiteNames[x.ID()]
}

func (x *xC02B) Info() *stt.SuiteInfo {

	return &stt.SuiteInfo{
		Mac:         names.MAC_NONE,
		CipherMode:  names.CMODE_GCM,
		Hash:        names.HASH_SHA256,
		HashSize:    sha256.Size,
		Cipher:      names.CIPHER_AES,
		KeySize:     16,
		KeySizeHMAC: 0,
		IVSize:      4,
		Auth:        names.SIG_ECDSA,
		KeyExchange: names.KX_ECDHE,
	}
}

func (x *xC02B) CertMe(ct *stt.CertCriteria) *stt.CertSelection {

	var selecto stt.CertSelection

	for _, fp := range x.RelatedCerts {
		chain := x.Pki.Get(fp)
		saSupport := x.Pki.GetSaSupport(fp)
		if len(chain) <= 0 {
			continue
		}

		if chain[0].PublicKeyAlgorithm == x509.Ed25519 {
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

		if chain[0].PublicKeyAlgorithm == x509.ECDSA {
			if !ecdsaCertMatchSG(ct.SG, chain[0]) {
				continue
			}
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

func (x *xC02B) MacMe(data, hashKey []byte) ([]byte, error) {
	return nil, fmt.Errorf("Suite '%v' has AEAD protect mode", x.Name())
}

func (x *xC02B) NewCipherAEAD(key []byte, seed bool) (*stt.AncAEAD, error) {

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

func (x *xC02B) UnprotectRec(dst, src []byte, sp *stt.Spec) ([]byte, error) {
	return aesGCMOpen(dst, src, sp)
}

// dst, src, content-type, spec
func (x *xC02B) ProtectRec(d, s []byte, c uint8, p *stt.Spec) ([]byte, error) {
	return aesGCMSeal(d, s, c, p)
}
