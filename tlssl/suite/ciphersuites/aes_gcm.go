package ciphersuites

import (
	"encoding/binary"
	"fmt"

	"github.com/julinox/funtls/systema"
	"github.com/julinox/funtls/tlssl"
	"github.com/julinox/funtls/tlssl/suite"
)

// var _AES_GCM_AAD_SZ = 12 + 1
// var _AES_GCM_NONCE_SZ = 12
var _AESGCM_TAG_SZ = 16
var _AESGCM_EXP_NONCE_SZ = 8
var _AESGCM_IMP_NONCE_SZ = 4
var _AESGCM_OVERHEAD_SZ = _AESGCM_EXP_NONCE_SZ + _AESGCM_TAG_SZ

func aesGCMSeal(dst, src []byte, ct uint8, spec *suite.Spec) ([]byte, error) {

	var aad []byte
	var nonce []byte
	var expNonce []byte

	myself := systema.MyName()
	if spec == nil {
		return nil, fmt.Errorf("%v | nil suite.spec", myself)
	}

	if spec.AAEAD == nil {
		return nil, fmt.Errorf("%v | nil suite.spec.aead", myself)
	}

	if cap(dst) < len(src)+tlssl.TLS_HEADER_SIZE+_AESGCM_OVERHEAD_SZ {
		return nil, fmt.Errorf("%v | dst buffer low cap", myself)
	}

	// explicit_nonce = nonce_seed + seqNumb
	eNonce := binary.BigEndian.Uint64(spec.AAEAD.NSeed) + spec.SeqNum
	expNonce = make([]byte, _AESGCM_EXP_NONCE_SZ)
	binary.BigEndian.PutUint64(expNonce, eNonce)

	// nonce = implicit_nonce | explicit_nonce
	nonce = append(nonce, spec.IV...)
	nonce = append(nonce, expNonce...)

	// AAD = seq_num | TLS_HEADER (type | version | len)
	seqNumSz := binary.Size(spec.SeqNum)
	headerAAD := tlssl.TLSHeadPacket(&tlssl.TLSHeader{
		ContentType: tlssl.ContentTypeType(ct),
		Version:     tlssl.TLS_VERSION1_2,
		Len:         len(src),
	})

	aad = make([]byte, seqNumSz, seqNumSz+tlssl.TLS_HEADER_SIZE)
	binary.BigEndian.PutUint64(aad, spec.SeqNum)
	aad = append(aad, headerAAD...)

	// build final Record (+ Seal)
	finalHeader := tlssl.TLSHeadPacket(&tlssl.TLSHeader{
		ContentType: tlssl.ContentTypeType(ct),
		Version:     tlssl.TLS_VERSION1_2,
		Len:         len(expNonce) + len(src) + _AESGCM_TAG_SZ,
	})

	dst = append(dst, finalHeader...)
	dst = append(dst, expNonce...)
	return spec.AAEAD.Cipher.Seal(dst, nonce, src, aad), nil
}

func aesGCMOpen(dst, src []byte, spec *suite.Spec) ([]byte, error) {

	var aad []byte
	var nonce []byte

	myself := systema.MyName()
	if spec == nil {
		return nil, fmt.Errorf("%v | nil suite.spec", myself)
	}

	if spec.AAEAD == nil {
		return nil, fmt.Errorf("%v | nil suite.spec.aead", myself)
	}

	if len(src) < tlssl.TLS_HEADER_SIZE+_AESGCM_OVERHEAD_SZ {
		return nil, fmt.Errorf("%v | TLS record mismatch sz 1", myself)
	}

	if cap(dst) < len(src)-(tlssl.TLS_HEADER_SIZE+_AESGCM_OVERHEAD_SZ) {
		return nil, fmt.Errorf("%v | dst buffer inssuficient cap", myself)
	}

	header := tlssl.TLSHead(src)
	data := src[tlssl.TLS_HEADER_SIZE:]
	cipherText := data[_AESGCM_EXP_NONCE_SZ:]

	// nonce = implicit_nonce | explicit_nonce
	nonce = append(nonce, spec.IV...)
	nonce = append(nonce, data[:_AESGCM_EXP_NONCE_SZ]...)

	// AAD = seq_num | TLS_HEADER (type | version | len)
	seqNumSz := binary.Size(spec.SeqNum)
	aad = make([]byte, seqNumSz, seqNumSz+tlssl.TLS_HEADER_SIZE)
	binary.BigEndian.PutUint64(aad, spec.SeqNum)
	header.Len = len(cipherText) - _AESGCM_TAG_SZ
	aad = append(aad, tlssl.TLSHeadPacket(header)...)

	// Open
	pt, err := spec.AAEAD.Cipher.Open(dst, nonce, cipherText, aad)
	if err != nil {
		return nil, err
	}

	return pt, nil
}
