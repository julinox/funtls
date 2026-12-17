package ciphersuites

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"fmt"
)

var _AES_GCM_AAD_SZ = 12 + 1
var _AES_GCM_NONCE_SZ = 12
var _AES_GCM_TAG_SZ = 16
var _AES_GCM_EXP_NONCE_SZ = 8
var _AES_GCM_IMP_NONCE_SZ = 4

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

// returns a copy of the AAD the spec built for an AES-GCM
// record, with its length corrected from the full record payload to the
// ciphertext length (payload minus explicit nonce and tag). The spec
// cannot do this itself: explicit nonce and tag sizes are suite-specific,
// so the adjustment is delegated to the suite to keep the spec agnostic.
func aesGCMOpenAAD(current []byte) []byte {

	var newAAD []byte

	overhead := _AES_GCM_EXP_NONCE_SZ + _AES_GCM_TAG_SZ
	currentSZ := int(binary.BigEndian.Uint16(current[len(current)-2:]))
	newAAD = make([]byte, len(current))
	actualSz := currentSZ - overhead
	copy(newAAD, current)
	binary.BigEndian.PutUint16(newAAD[len(newAAD)-2:], uint16(actualSz))
	return newAAD
}

// Only AES for now, but this hardcoded value dog up a design flaw
// SPEC must be reformed and MTE/ETM/AEAD must be handled a suite level

func GenerateSZRandom(sz int) ([]byte, error) {

	iv := make([]byte, sz)
	_, err := rand.Read(iv)
	if err != nil {
		return nil, err
	}

	return iv, nil
}
