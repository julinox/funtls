package suite

import (
	"crypto/cipher"
	"fmt"

	pki "github.com/julinox/funtls/tlssl/certpki"
	"github.com/julinox/funtls/tlssl/ftbuffer"
	"github.com/julinox/funtls/tlssl/names"
)

// For AES-GCM suites, the IV concept differs from CBC.
// The IV is actually known as a 'Nonce', and has two parts:
// the Implicit Nonce (a.k.a. Salt) and the Explicit Nonce.
// Nonce = Implicit Nonce | Explicit Nonce. For GCM,
// the total size is 12 bytes (4 + 8).

type SeshKeys struct {
	Key  []byte
	HKey []byte // for GCM ciphers this is AAD (i.e SEQ_NUM | TLS_HEADER)
	IV   []byte // for GCM ciphers this is implicit_nonce (PRF IV)
	AEAD cipher.AEAD
}

type AncAEAD struct {
	NSeed  []byte
	Cipher cipher.AEAD
}

type Spec struct {
	ProtecMode int
	Key        []byte
	HKey       []byte
	IV         []byte
	SeqNum     uint64
	AAEAD      *AncAEAD
	SPoolBuf   *ftbuffer.PoolBuff
}

type SuiteInfo struct {
	Mac         int // MAC algorithm
	CipherMode  int
	Hash        int
	HashSize    int
	Cipher      int
	KeySize     int
	KeySizeHMAC int
	IVSize      int
	KeyExchange int
	Auth        int // Signature algorithm
}

type CertCriteria struct {
	SG  []uint16
	SA  []uint16
	Sni []string
}

type CertSelection struct {
	Group              uint16
	Fingerprint        []byte
	SignatureAlgorithm uint16
}

type SuiteEnv struct {
	IsClient     bool
	Pki          pki.CertPKI
	RelatedCerts [][]byte
}

type InitSuite func(*SuiteEnv) (Suite, error)

type Suite interface {
	ID() uint16
	Name() string
	Info() *SuiteInfo
	//HashMe([]byte) ([]byte, error)
	MacMe([]byte, []byte) ([]byte, error)
	CertMe(*CertCriteria) *CertSelection
	//Cipher([]byte, []byte, *SeshKeys) ([]byte, error)
	//CipherNot([]byte, []byte, *SeshKeys) ([]byte, error)

	// La revolucion
	NewCipherAEAD([]byte, bool) (*AncAEAD, error)
	ProtectRec([]byte, []byte, uint8, *Spec) ([]byte, error)
	UnprotectRec([]byte, []byte, *Spec) ([]byte, error)
}

func (sc *SeshKeys) Print() string {

	return fmt.Sprintf("IV: %s\nKey: %s\nHKey: %s",
		sc.IV, sc.Key, sc.HKey)
}

func (sc *SeshKeys) PrintRaw() string {

	return fmt.Sprintf("IV: %x\nKey: %x\nHKey: %x",
		sc.IV, sc.Key, sc.HKey)
}

func (info *SuiteInfo) Print() string {

	var str string

	str += fmt.Sprintf("CipherType: %s\n", modeToString(info.CipherMode))
	str += fmt.Sprintf("HashName: %s\n", hashToString(info.Hash))
	str += fmt.Sprintf("CipherName: %s\n", cipherToString(info.Cipher))
	str += fmt.Sprintf("KeySize: %d\n", info.KeySize)
	str += fmt.Sprintf("KeySizeHMAC: %d\n", info.KeySizeHMAC)
	str += fmt.Sprintf("IVSize: %d\n", info.IVSize)
	str += fmt.Sprintf("Auth: %s\n", signatureToString(info.Auth))
	str += fmt.Sprintf("KeyExchange: %s",
		keyExchangeToString(info.KeyExchange))
	return str
}

func keyExchangeToString(keyExchange int) string {

	switch keyExchange {
	case names.KX_RSA:
		return "RSA"
	case names.KX_ECDHE:
		return "ECDHE"
	case names.KX_ECDH:
		return "ECDH"
	case names.KX_DH:
		return "DH"
	case names.KX_DHE:
		return "DHE"
	}

	return "Unknown"
}

func signatureToString(signature int) string {
	switch signature {
	case names.SIG_RSA:
		return "RSA"
	case names.SIG_DSS:
		return "DSA"
	case names.SIG_ECDSA:
		return "ECDSA"
	}

	return "Unknown"
}

func cipherToString(cipher int) string {

	switch cipher {
	case names.CIPHER_AES:
		return "AES"
	case names.CIPHER_CHACHA20:
		return "CHACHA20"
	case names.CIPHER_3DES:
		return "3DES"
	case names.CIPHER_RC4:
		return "RC4"
	}

	return "Unknown"
}

func hashToString(hash int) string {

	switch hash {
	case names.HASH_SHA1:
		return "SHA1"
	case names.HASH_SHA256:
		return "SHA256"
	case names.HASH_SHA384:
		return "SHA384"
	case names.HASH_SHA512:
		return "SHA512"
	case names.HASH_MD5:
		return "MD5"
	}

	return "Unknown"
}

func modeToString(cipherType int) string {

	/*switch cipherType {
	case names.CIPHER_STREAM:
		return "STREAM"
	case names.CIPHER_CBC:
		return "CBC"
	case names.CIPHER_AEAD:
		return "AEAD"
	}*/

	return "Unknown"
}
