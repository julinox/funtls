package cipherspec

/*
struct {
	ContentType type;
	ProtocolVersion version;
	uint16 length;
	select (SecurityParameters.cipher_type) {
		case stream: GenericStreamCipher;
		case block: GenericBlockCipher;
		case aead: GenericAEADCipher;
	} fragment;
} TLSCiphertext

 struct {
	opaque IV[SecurityParameters.record_iv_length];
	block-ciphered struct {
		opaque content[TLSCompressed.length];
		opaque MAC[SecurityParameters.mac_length];
		uint8 padding[GenericBlockCipher.padding_length];
		uint8 padding_length;
	};
} GenericBlockCipher;

MAC(MAC_write_key,
	seq_num +
	TLSCompressed.type +
	TLSCompressed.version +
	TLSCompressed.length +
	TLSCompressed.fragment);
*/

// When ciphersuite uses CBC (Cipher Block Chaining) the MAC
// (Message Authentication Code) is computed separately. That
// means that MAC mode (MTE/ETM) only happens on CBC ciphersuites.

// When ciphersuite uses AEAD (Authenticated Encryption with Associated Data),
// the MAC is included in the ciphertext, and the MAC computation
// is integrated into the encryption process. In this case, the MAC
// is not computed separately, and the MACMode does not affect the
// encryption/decryption process. The AEAD ciphersuite handles both
// encryption and MAC computation in a single step.
//
// Decrypt/Encryt functions validate several length of the input
// In general, the following rules apply:
//   * TLS Record must be at least TLS_HEADER_SIZE + LEN_SIZE
// CBC ciphersuites:
//   * Must have at least TLS_HEADER_SIZE + IV_SIZE + MAC_SIZE
//   * Decrypted data must be at least IV_SIZE + MAC_SIZE
// AEAD ciphersuites:
import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"fmt"

	"github.com/julinox/funtls/systema"
	"github.com/julinox/funtls/tlssl"
	"github.com/julinox/funtls/tlssl/ftbuffer"
	"github.com/julinox/funtls/tlssl/names"
	"github.com/julinox/funtls/tlssl/suite"
)

var _EXPLICIT_NONCED = 8

type CipherSpec interface {
	SeqNumber() uint64
	SeqNumIncrement() error
	EncryptRec([]byte, []byte, uint8) ([]byte, error)
	DecryptRec([]byte, []byte) ([]byte, error)
}

type xCS struct {
	specID        int
	macMode       int
	seqNum        uint64
	keys          *tlssl.Keys
	aead          cipher.AEAD
	aeadNonceSeed uint64
	cipherSuite   suite.Suite
	srcPoolBuff   *ftbuffer.PoolBuff
}

func NewCipherSpec(cs suite.Suite, keys *tlssl.Keys, mode, id int) CipherSpec {

	/*var newSpec xCS

	if cs == nil || keys == nil {
		return nil
	}

	switch mode {
	case tlssl.MODE_MTE:
		newSpec.macMode = tlssl.MODE_MTE
	case tlssl.MODE_ETM:
		newSpec.macMode = tlssl.MODE_ETM
	default:
		return nil
	}

	if cs.Info().CipherMode == names.CIPHER_AEAD {
		block, err := aes.NewCipher(keys.Key)
		if err != nil {
			return nil
		}

		newSpec.aead, err = cipher.NewGCM(block)
		if err != nil {
			return nil
		}

		newSpec.aeadNonceSeed, err = aeadNonce(cs)
		if err != nil {
			return nil
		}
	}

	newSpec.specID = id
	newSpec.seqNum = 0
	newSpec.keys = keys
	newSpec.cipherSuite = cs
	newSpec.srcPoolBuff = ftbuffer.NewPoolBuff(tlssl.MALLOCBUFF,
		tlssl.SpecName[id])
	return &newSpec*/

	return nil
}

func (x *xCS) SeqNumber() uint64 {
	return x.seqNum
}

func (x *xCS) SeqNumIncrement() error {

	if x.seqNum == ^uint64(0) {
		return fmt.Errorf("sequence number overflow")
	}

	x.seqNum++
	return nil
}

// Returns a buffer containing a TLS encrypted record, ready to be
// send on the wire ('pt' means 'plaintext')
func (x *xCS) EncryptRec(dst []byte, src []byte, ct uint8) ([]byte, error) {

	if x.srcPoolBuff == nil {
		return nil, fmt.Errorf("nil srcpoolbuff for encrypt")
	}

	record, err := x.encryptRec(dst, src, ct)
	if err0 := x.SeqNumIncrement(); err0 != nil {
		return nil, err
	}

	return record, err
}

// Returns a buffer containing pure plaintext.
// 'ct' is the ciphertext to decipher
func (x *xCS) DecryptRec(dst []byte, src []byte) ([]byte, error) {

	if x.srcPoolBuff == nil {
		return nil, fmt.Errorf("nill srcpoolbuff for decrypt")
	}

	pt, err := x.decryptRec(dst, src)
	if err0 := x.SeqNumIncrement(); err0 != nil {
		return nil, err
	}

	return pt, err
}

// Returns a buffer containing the MAC calculated for the given data.
func (x *xCS) macintosh(data []byte, ct uint8) ([]byte, error) {

	var macData []byte
	var macTLSHeader tlssl.TLSHeader

	t := tlssl.ContentTypeType(ct)
	myself := systema.MyName()
	switch t {
	case tlssl.ContentTypeHandshake,
		tlssl.ContentTypeAlert,
		tlssl.ContentTypeApplicationData:
		break

	default:
		return nil, fmt.Errorf("invalid ContentType(%v): %d", myself, t)
	}

	macTLSHeader.ContentType = t
	macTLSHeader.Version = tlssl.TLS_VERSION1_2
	macTLSHeader.Len = len(data)
	macData = append(macData, seqNumToBytes(x.seqNum)...)
	macData = append(macData, tlssl.TLSHeadPacket(&macTLSHeader)...)
	macData = append(macData, data...)
	return x.cipherSuite.MacMe(macData, x.keys.Hkey)
}

func seqNumToBytes(sn uint64) []byte {

	seqNumBytes := make([]byte, 8)
	binary.BigEndian.PutUint64(seqNumBytes, sn)
	return seqNumBytes
}

func generateIVNonce(sz int) ([]byte, error) {

	iv := make([]byte, sz)
	_, err := rand.Read(iv)
	if err != nil {
		return nil, err
	}

	return iv, nil
}

// Only AES for now, but this hardcoded value dog up a design flaw
// SPEC must be reformed and MTE/ETM/AEAD must be handled a suite level
func aeadNonce(cs suite.Suite) (uint64, error) {

	var err error
	var seed []byte

	switch cs.Info().Cipher {
	case names.CIPHER_AES:
		seed, err = generateIVNonce(_EXPLICIT_NONCED)
	default:
		return 0, fmt.Errorf("only support for AEAD: AES-GCM")
	}

	if err != nil {
		return 0, err
	}

	return binary.BigEndian.Uint64(seed), nil
}
