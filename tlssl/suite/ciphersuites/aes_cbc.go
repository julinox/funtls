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
//   - The first IV-Sized bytes of the decrypted message are "random" bytes,
//     the rest is HandshakeHeader + verified data + MAC (if MTE).
//   - The MAC is computed over the HandshakeHeader and the verified data.
// func aesCBCDecryptMTE(){}

// When seqnum is zero it means we are dealing with the FINISHED message
// which (based on observation) has the following implications:
//   - The IV to use is the derived one (x.keys.IV).
//   - The first IV-Sized bytes of the encrypted message are random bytes,
//   - MAC is calculated over the plaintext (HandshakeHeader + verified data).
//   - No IV preceding the ciphertext.
//   - Final TLS record is: [TLSHEADER | E( IV | pt | MAC)], where pt is
//     HandshakeHeader + verified data
func aesCBCDecryptETM(dst, src []byte, hp *csHelper) ([]byte, error) {

	var iv []byte
	var givenMAC []byte
	var cipherText []byte

	if len(src) == 0 || hp == nil {
		return nil, fmt.Errorf("are you kidding me?")
	}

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
	auxMAC := src[tlssl.TLS_HEADER_SIZE : len(src)-hp.csuite.Info().HashSize]
	computedMAC, err := macintosh(auxMAC, uint8(header.ContentType), hp)
	if err != nil {
		return nil, fmt.Errorf("%v | MAC calc err: %v", myself, err)
	}

	if !hmac.Equal(givenMAC, computedMAC) {
		return nil, fmt.Errorf("%v | ggg- MAC mismatch", myself)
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

func aesCBCEncryptETM(dst, src []byte, hp *csHelper) ([]byte, error) {

	var err error
	var iv []byte
	var plainText []byte
	var cipherText []byte

	if hp == nil {
		return nil, fmt.Errorf("are you kidding me?")
	}

	myself := systema.MyName()
	iv, err = GenerateSZRandom(hp.csuite.Info().IVSize)
	if err != nil {
		return nil, fmt.Errorf("%v | random gen failed: %v", myself, err)
	}

	paddingLen := 16 - (len(src) % 16)
	requiredCap := tlssl.TLS_HEADER_SIZE + hp.csuite.Info().IVSize + len(src) +
		paddingLen + hp.csuite.Info().HashSize
	if cap(dst) < requiredCap {
		return nil, fmt.Errorf("%v | cap(dst) < required", myself)
	}

	header := &tlssl.TLSHeader{
		ContentType: tlssl.ContentTypeType(hp.contentType),
		Version:     tlssl.TLS_VERSION1_2,
		Len:         requiredCap - tlssl.TLS_HEADER_SIZE,
	}

	dst = append(dst, tlssl.TLSHeadPacket(header)...)
	if hp.spec.SeqNum == 0 {
		plainText = append(iv, src...)
		iv = hp.spec.IV
	} else {
		plainText = append(plainText, src...)
		dst = append(dst, iv...)
	}

	upperBound := len(dst) + len(plainText) + paddingLen
	cipherText, err = aesCBCEncrypt(dst[len(dst):upperBound],
		plainText, hp.spec.Key, iv)
	if err != nil {
		return nil, fmt.Errorf("%v | %v", myself, err)
	}

	dst = dst[:len(dst)+len(cipherText)]
	computedMAC, err := macintosh(dst[tlssl.TLS_HEADER_SIZE:],
		uint8(header.ContentType), hp)
	if err != nil {
		return nil, fmt.Errorf("%v | %v", myself, err)
	}

	return append(dst, computedMAC...), nil
}

func aesCBCEncrypt(dst, src, key, iv []byte) ([]byte, error) {

	padLen := aes.BlockSize - (len(src) % aes.BlockSize)
	requiredLen := len(src) + padLen
	if cap(dst) < requiredLen {
		return nil, fmt.Errorf("cap shorter than req-len: %v", requiredLen)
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
