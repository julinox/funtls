package cipherspec

import (
	"github.com/julinox/funtls/tlssl"
)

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

type CipherSpec interface {
	SeqNumber() uint64
	SeqNumIncrement() error
	EncryptRec([]byte, []byte, uint8) ([]byte, error)
	DecryptRec([]byte, []byte) ([]byte, error)
}

type CipherSpecCfg struct {
	RW         int
	ProtecMode int
	SeshKeys   *tlssl.Keys
}
