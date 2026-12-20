package ciphersuites

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"fmt"

	"github.com/julinox/funtls/systema"
	"github.com/julinox/funtls/tlssl"
)

// When seqnum is zero it means we are dealing with the FINISHED message
// which (based on observation) has the following implications:
//   - The IV is not present in the record (x.keys.IV is used instead)
//   - The entire message is the ciphertext (again theres no preceding IV).
//   - The first IV-Sized bytes of the decrypted message are random bytes,
//     the rest is HandshakeHeader + verified data + MAC (if MTE).
//   - The MAC is computed over the HandshakeHeader and the verified data.
func aesCBCDecryptETM(dst, src []byte, hp *csHelper) ([]byte, error) {

	var iv []byte
	var givenMAC []byte
	var cipherText []byte

	myself := systema.MyName()
	ivSZ := hp.csuite.Info().IVSize
	hashSZ := hp.csuite.Info().HashSize
	overHead := tlssl.TLS_HEADER_SIZE + ivSZ + hashSZ
	if len(src) < overHead {
		return nil, fmt.Errorf("%v | TLS record incomplete", myself)
	}

	header := tlssl.TLSHead(src[:tlssl.TLS_HEADER_SIZE])
	if len(src)-tlssl.TLS_HEADER_SIZE != header.Len {
		return nil, fmt.Errorf("%v | TLS record len mismatch", myself)
	}

	if hp.spec.SeqNum == 0 {
		iv = hp.spec.IV
		cipherText = src[tlssl.TLS_HEADER_SIZE : len(src)-hashSZ]
	} else {
		iv = src[tlssl.TLS_HEADER_SIZE : tlssl.TLS_HEADER_SIZE+ivSZ]
		cipherText = src[tlssl.TLS_HEADER_SIZE+ivSZ : len(src)-hashSZ]
	}

	// MAC checking
	givenMAC = src[len(src)-hp.csuite.Info().HashSize:]
	computedMAC, err := macintosh(cipherText, uint8(header.ContentType), hp)
	if err != nil {
		return nil, fmt.Errorf("%v | MAC calc err: %v", myself, err)
	}

	if !hmac.Equal(givenMAC, computedMAC) {
		return nil, fmt.Errorf("%v | MAC mismatch(%v)", myself)
	}

	// Decrypt
	dst, err = aesCBCDecrypt(dst, cipherText, hp.spec.Key, iv)
	if err != nil {
		return nil, fmt.Errorf("%v | decrypt err: %v", myself, err)
	}

	if hp.spec.SeqNum == 0 {
		copy(dst, dst[ivSZ:])
		dst = dst[:len(dst)-ivSZ]
	}

	return dst, nil
}

func aesCBCEncrypt(dst, src, key, iv []byte) ([]byte, error) {

	padLen := aes.BlockSize - (len(src) % aes.BlockSize)
	requiredLen := len(src) + padLen
	if cap(dst) < requiredLen {
		return nil, fmt.Errorf("dst-cap does not meet requiredLen: %v vs %v",
			cap(dst), requiredLen)
	}

	dst = dst[:requiredLen]
	copy(dst, src)
	padding := dst[len(src):]
	padByte := byte(padLen - 1)
	for i := range padding {
		padding[i] = padByte
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	syphonFilter := cipher.NewCBCEncrypter(block, iv)
	syphonFilter.CryptBlocks(dst, dst)
	return dst, nil
}

func aesCBCDecrypt(dst, src, key, iv []byte) ([]byte, error) {

	if cap(dst) < len(src) {
		fmt.Printf("cap: %v | src: %v\n", cap(dst), len(src))
		return nil, fmt.Errorf("dstLen does not meet requiredLen: %v vs %v",
			cap(dst), len(src))
	}

	dst = dst[:len(src)]
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	syphonFilter := cipher.NewCBCDecrypter(block, iv)
	syphonFilter.CryptBlocks(dst, src)
	if len(dst) == 0 {
		return nil, fmt.Errorf("cbc decrypt data is empty")
	}

	paddingLen := int(dst[len(dst)-1])
	if paddingLen > len(dst) {
		return nil, fmt.Errorf("cbc decrypt invalid padding len")
	}

	return dst[:len(dst)-(paddingLen)-1], nil
}

func GenerateSZRandom(sz int) ([]byte, error) {

	iv := make([]byte, sz)
	_, err := rand.Read(iv)
	if err != nil {
		return nil, err
	}

	return iv, nil
}
