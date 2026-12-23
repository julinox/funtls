package ciphersuites

import (
	"crypto/hmac"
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
func aesCBCDecryptETM(dst, src []byte, hp *csHelper) ([]byte, error) {

	var iv []byte
	var givenMAC []byte
	var cipherText []byte

	if len(src) == 0 || hp == nil {
		return nil, fmt.Errorf("cipherspec helper unsetted")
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
	auxPtr := src[tlssl.TLS_HEADER_SIZE : len(src)-hp.csuite.Info().HashSize]
	computedMAC, err := macintosh(auxPtr, uint8(header.ContentType), hp)
	if err != nil {
		return nil, fmt.Errorf("%v | MAC calc err: %v", myself, err)
	}

	if !hmac.Equal(givenMAC, computedMAC) {
		return nil, fmt.Errorf("%v | MAC mismatch", myself)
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
		return nil, fmt.Errorf("cipherspec helper unsetted")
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

func aesCBCDecryptMTE(dst, src []byte, hp *csHelper) ([]byte, error) {

	var iv []byte
	var givenMAC []byte
	var cipherText []byte

	if len(src) == 0 || hp == nil {
		return nil, fmt.Errorf("cipherspec helper unsetted")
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
		cipherText = src[tlssl.TLS_HEADER_SIZE:]
	} else {
		iv = src[tlssl.TLS_HEADER_SIZE : tlssl.TLS_HEADER_SIZE+ivSZ]
		cipherText = src[tlssl.TLS_HEADER_SIZE+ivSZ:]
	}

	// Decrypt
	dst, err := aesCBCDecrypt(dst, cipherText, hp.spec.Key, iv)
	if err != nil {
		return nil, fmt.Errorf("%v | decrypt err: %v", myself, err)
	}

	if hp.spec.SeqNum == 0 {
		copy(dst, dst[ivSZ:])
		dst = dst[:len(dst)-ivSZ]
	}

	givenMAC = dst[len(dst)-hashSZ:]
	computedMAC, err := macintosh(dst[:len(dst)-hp.csuite.Info().HashSize],
		uint8(header.ContentType), hp)
	if !hmac.Equal(givenMAC, computedMAC) {
		return nil, fmt.Errorf("%v | MAC mismatch", myself)
	}

	return dst[:len(dst)-hashSZ], nil
}

func aesCBCEncryptMTE(dst, src []byte, hp *csHelper) ([]byte, error) {

	var err error
	var iv []byte
	var cipherText []byte

	if hp == nil {
		return nil, fmt.Errorf("cipherspec helper unsetted")
	}

	myself := systema.MyName()
	if hp.spec.SPoolBuf == nil {
		return nil, fmt.Errorf("%v | nil src-poolbuffer", myself)
	}

	iv, err = GenerateSZRandom(hp.csuite.Info().IVSize)
	if err != nil {
		return nil, fmt.Errorf("%v | random gen failed: %v", myself, err)
	}

	paddingLen := 16 - ((len(src) + hp.csuite.Info().HashSize) % 16)
	requiredCap := tlssl.TLS_HEADER_SIZE + hp.csuite.Info().IVSize + len(src) +
		paddingLen + hp.csuite.Info().HashSize
	if cap(dst) < requiredCap {
		return nil, fmt.Errorf("%v | cap(dst) < required", myself)
	}

	srcBuff := hp.spec.SPoolBuf.Get()
	defer hp.spec.SPoolBuf.Put(srcBuff)
	if cap(srcBuff) < requiredCap-(tlssl.TLS_HEADER_SIZE+paddingLen) {
		return nil, fmt.Errorf("cap(src-poolbufer) < required")
	}

	header := &tlssl.TLSHeader{
		ContentType: tlssl.ContentTypeType(hp.contentType),
		Version:     tlssl.TLS_VERSION1_2,
		Len:         requiredCap - tlssl.TLS_HEADER_SIZE,
	}

	computedMAC, err := macintosh(src, uint8(header.ContentType), hp)
	if err != nil {
		return nil, fmt.Errorf("%v | %v", myself, err)
	}

	dst = append(dst, tlssl.TLSHeadPacket(header)...)
	if hp.spec.SeqNum == 0 {
		srcBuff = append(srcBuff, iv...)
		srcBuff = append(srcBuff, src...)
		srcBuff = append(srcBuff, computedMAC...)
		iv = hp.spec.IV
	} else {
		srcBuff = append(srcBuff, src...)
		srcBuff = append(srcBuff, computedMAC...)
		dst = append(dst, iv...)
	}

	cipherText, err = aesCBCEncrypt(dst[len(dst):], srcBuff, hp.spec.Key, iv)
	if err != nil {
		return nil, fmt.Errorf("%v | %v", myself, err)
	}

	return dst[:len(dst)+len(cipherText)], nil
}
