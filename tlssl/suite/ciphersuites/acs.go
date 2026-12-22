package ciphersuites

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"fmt"

	"github.com/julinox/funtls/systema"
	"github.com/julinox/funtls/tlssl"
	stt "github.com/julinox/funtls/tlssl/suite"
)

type csHelper struct {
	spec        *stt.Spec
	csuite      stt.Suite
	contentType uint8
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

func macintosh(data []byte, ct uint8, hp *csHelper) ([]byte, error) {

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
	macData = append(macData, seqNumToBytes(hp.spec.SeqNum)...)
	macData = append(macData, tlssl.TLSHeadPacket(&macTLSHeader)...)
	macData = append(macData, data...)
	return hp.csuite.MacMe(macData, hp.spec.HKey)
}

func seqNumToBytes(sn uint64) []byte {

	seqNumBytes := make([]byte, 8)
	binary.BigEndian.PutUint64(seqNumBytes, sn)
	return seqNumBytes
}
