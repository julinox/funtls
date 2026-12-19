package ciphersuites

import (
	"fmt"

	"github.com/julinox/funtls/tlssl/names"
	"github.com/julinox/funtls/tlssl/suite"
)

type xC02B struct {
	info *suiteBaseInfo
}

func EcdheEcdsaAes128GcmSha256(env *suite.SuiteEnv) (suite.Suite, error) {

	var newSuite xC02B

	if env == nil || env.Pki == nil {
		return nil, fmt.Errorf("nil env/pki")
	}

	/*newSuite.info = certPreselect(opts, ecdsaCertCheck)
	if len(newSuite.info.relatedcerts) == 0 {
		opts.Lg.Warnf("Suite registered (no certs): %v", newSuite.Name())
		return nil

	} else {
		opts.Lg.Infof("Suite registered: %v [%v]", newSuite.Name(),
			printCertNameType(newSuite.info.relatedcerts))
	}

	newSuite.info.certPki = opts.Pki*/
	return &newSuite, nil
}

func (x *xC02B) ID() uint16 {
	return 0xC02B
}

func (x *xC02B) Name() string {
	return suite.CipherSuiteNames[x.ID()]
}

func (x *xC02B) Info() *suite.SuiteInfo {

	return &suite.SuiteInfo{
		Mac:         names.MAC_HMAC,
		CipherMode:  names.CMODE_GCM,
		Hash:        names.HASH_SHA256,
		HashSize:    32,
		Cipher:      names.CIPHER_AES,
		KeySize:     16,
		KeySizeHMAC: 0,
		IVSize:      4,
		Auth:        names.SIG_ECDSA,
		KeyExchange: names.KX_ECDHE,
	}
}

func (x *xC02B) UnprotectRec(dst, src []byte, sp *suite.Spec) ([]byte, error) {

	return nil, fmt.Errorf("Unprotect WIP: %v", x.Name())
}

func (x *xC02B) ProtectRec(dst, src []byte, ct uint8, cs *suite.Spec) ([]byte, error) {

	return nil, fmt.Errorf("Protect WIP: %v", x.Name())
}

func (x *xC02B) NewCipherAEAD(key []byte, seed bool) (*suite.AncAEAD, error) {
	return nil, fmt.Errorf("Suite '%v' is not AEAD", x.Name())
}

func (x *xC02B) Cipher(dst []byte, src []byte, sk *suite.SeshKeys) ([]byte, error) {

	/*var err error

	err = x.basicCheck(sk)
	if err != nil {
		return nil, err
	}

	pmsEnc := &aesParams{
		key:       sk.Key,
		ivOrNonce: sk.IV,
		out:       make([]byte, 60, 100),
	}

	err = aesGCMEncrypt(pmsEnc)
	fmt.Printf("PMSOUT: %x\n", pmsEnc.out)

	pmsDec := &aesParams{
		key:       sk.Key,
		ivOrNonce: sk.IV,
		data:      pmsEnc.out,
	}

	err1 := aesGCMDecrypt(pmsDec)
	if err1 != nil {
		fmt.Println("EPAPPP: ", err1)
	}

	fmt.Printf("PMSOUT: %s\n", pmsDec.out)*/
	return nil, nil
}

func (x *xC02B) CipherNot(dst, src []byte, sk *suite.SeshKeys) ([]byte, error) {

	/*var err error

	err = x.basicCheck(sk)
	if err != nil {
		return nil, err
	}

	pms := &aesParams{
		key:       sk.Key,
		ivOrNonce: sk.IV,
	}

	err = aesGCMDecrypt(pms)
	return pms.out, err*/
	return nil, nil
}

func (x *xC02B) MacMe(data, hashKey []byte) ([]byte, error) {
	return nil, fmt.Errorf("0xC02B Macintosh not implemented")
}

func (x *xC02B) HashMe(data []byte) ([]byte, error) {
	return nil, fmt.Errorf("0xC02B HashMe not implemented")
}

func (x *xC02B) CertMe(ct *suite.CertCriteria) *suite.CertSelection {
	return nil
}

func (x *xC02B) basicCheck(sk *suite.SeshKeys) error {

	if sk == nil {
		return fmt.Errorf("nil SuiteContext(%v)", x.Name())
	}

	if len(sk.Key) != x.Info().KeySize {
		return fmt.Errorf("invalid key size(%v)", x.Name())
	}

	if len(sk.IV) != x.Info().IVSize+_AESGCM_EXP_NONCE_SZ {
		return fmt.Errorf("invalid Nonce size(%v)", x.Name())
	}

	return nil
}
