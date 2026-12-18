package ciphersuites

import (
	"encoding/binary"
	"fmt"

	"github.com/julinox/funtls/tlssl"
	"github.com/julinox/funtls/tlssl/suite"
)

// var _AES_GCM_AAD_SZ = 12 + 1
// var _AES_GCM_NONCE_SZ = 12
var _AESGCM_TAG_SZ = 16
var _AESGCM_EXP_NONCE_SZ = 8
var _AESGCM_IMP_NONCE_SZ = 4
var _AESGCM_OVERHEAD_SZ = _AESGCM_EXP_NONCE_SZ + _AESGCM_TAG_SZ

func aesGCMOpen(dst, src []byte, spec *suite.Spec) ([]byte, error) {

	var aad []byte
	var nonce []byte

	if spec == nil {
		return nil, fmt.Errorf("nil suite.Spec")
	}

	if spec.AAEAD == nil {
		return nil, fmt.Errorf("nil suite.Spec.aead")
	}

	if len(src) < tlssl.TLS_HEADER_SIZE+_AESGCM_OVERHEAD_SZ {
		return nil, fmt.Errorf("TLS record mismatch sz 1")
	}

	if cap(dst) < len(src)-(tlssl.TLS_HEADER_SIZE+_AESGCM_OVERHEAD_SZ) {
		return nil, fmt.Errorf("dst buffer inssuficient cap")
	}

	header := tlssl.TLSHead(src)
	data := src[tlssl.TLS_HEADER_SIZE:]
	cipherText := data[_AESGCM_EXP_NONCE_SZ:]

	// nonce = implicit_nonce | explicit_noce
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
