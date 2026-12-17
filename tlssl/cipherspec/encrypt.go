package cipherspec

import (
	"fmt"

	"github.com/julinox/funtls/systema"
	"github.com/julinox/funtls/tlssl"
	"github.com/julinox/funtls/tlssl/suite"
)

func (x *xCS) encryptRec(dst, src []byte, ct uint8) ([]byte, error) {

	/*var err error
	var record []byte

	if x.cipherSuite.Info().CipherMode == names.CIPHER_CBC {
		switch x.macMode {
		case tlssl.MODE_MTE:
			record, err = x.encryptMTE(dst, src, ct)

		case tlssl.MODE_ETM:
			record, err = x.encryptETM(dst, src, ct)

		default:
			return nil, fmt.Errorf("unsupported macMode: %v", x.macMode)
		}

	} else if x.cipherSuite.Info().CipherMode == names.CIPHER_AEAD {
		record, err = x.encryptAEAD(dst, src, ct)

	} else {
		return nil, fmt.Errorf("unsupported CipherType: %v",
			x.cipherSuite.Info().CipherMode)
	}

	return record, err*/

	return nil, fmt.Errorf("SPEC-OLD-err1")
}

// 'fragment' is the final encrypted data (without the TLS header)
// The name 'fragment' comes from RFC 5246, section 6.2.3 (TLSCiphertext)

// When seqnum is zero it means we are dealing with the FINISHED message
// which (based on observation) has the following implications:
//   - The IV to use is the derived one (x.keys.IV).
//   - The first IV-Sized bytes of the encrypted message are random bytes,
//   - MAC is calculated over the plaintext (HandshakeHeader + verified data).
//   - No IV preceding the ciphertext.
//   - Final TLS record is: [TLSHEADER | E( IV | pt | MAC)], where pt is
//     HandshakeHeader + verified data

func (x *xCS) encryptMTE(dst, src []byte, ct uint8) ([]byte, error) {

	var err error
	var sk suite.SeshKeys

	myself := systema.MyName()
	if len(src) == 0 {
		return nil, fmt.Errorf("empty plaintext (%v)", myself)
	}

	ivSz := x.cipherSuite.Info().IVSize
	if cap(dst) < tlssl.TLS_HEADER_SIZE+ivSz {
		return nil, fmt.Errorf("dst capacity is too smal for buffer")
	}

	iv, err := generateIVNonce(ivSz)
	if err != nil {
		return nil, fmt.Errorf("generateIVNonce(%v): %v", myself, err)
	}

	mac, err := x.macintosh(src, ct)
	if err != nil {
		return nil, fmt.Errorf("macOS(%v): %v", myself, err)
	}

	sk.Key = x.keys.Key
	srcBuff := x.srcPoolBuff.Get()
	defer x.srcPoolBuff.Put(srcBuff)
	offset := dst[:tlssl.TLS_HEADER_SIZE]
	if x.seqNum == 0 {
		srcBuff = append(srcBuff, iv...)
		srcBuff = append(srcBuff, src...)
		srcBuff = append(srcBuff, mac...)
		sk.IV = x.keys.IV
	} else {
		srcBuff = append(srcBuff, src...)
		srcBuff = append(srcBuff, mac...)
		offset = append(offset, iv...)
		sk.IV = iv
	}

	ciphered, err := x.cipherSuite.Cipher(offset[len(offset):], srcBuff, &sk)
	if err != nil {
		return nil, fmt.Errorf("Ciphering(%v): %v", myself, err)
	}

	offset = offset[:len(offset)+len(ciphered)]
	header := tlssl.TLSHeadPacket(&tlssl.TLSHeader{
		ContentType: tlssl.ContentTypeType(ct),
		Version:     tlssl.TLS_VERSION1_2,
		Len:         len(offset) - tlssl.TLS_HEADER_SIZE,
	})

	copy(offset, header)
	return offset, nil
}

func (x *xCS) encryptETM(dst, src []byte, ct uint8) ([]byte, error) {

	var err error
	var fragment []byte
	var sk suite.SeshKeys

	myself := systema.MyName()
	if len(src) == 0 {
		return nil, fmt.Errorf("empty plaintext (%v)", myself)
	}

	iv, err := generateIVNonce(x.cipherSuite.Info().IVSize)
	if err != nil {
		return nil, fmt.Errorf("generateIVNonce(%v): %v", myself, err)
	}

	srcBuff := x.srcPoolBuff.Get()
	defer x.srcPoolBuff.Put(srcBuff)
	if x.seqNum == 0 {
		sk.IV = x.keys.IV
		srcBuff = append(srcBuff, iv...)
	} else {
		sk.IV = iv
		fragment = append(fragment, iv...)
	}

	sk.Key = x.keys.Key
	srcBuff = append(srcBuff, src...)
	ciphered, err := x.cipherSuite.Cipher(dst, srcBuff, &sk)
	if err != nil {
		return nil, fmt.Errorf("Ciphering(%v): %v", myself, err)
	}

	fragment = append(fragment, ciphered...)
	mac, err := x.macintosh(fragment, ct)
	if err != nil {
		return nil, fmt.Errorf("macOS(%v): %v", myself, err)
	}

	fragment = append(fragment, mac...)
	header := tlssl.TLSHeadPacket(&tlssl.TLSHeader{
		ContentType: tlssl.ContentTypeType(ct),
		Version:     tlssl.TLS_VERSION1_2,
		Len:         len(fragment),
	})

	return append(header, fragment...), nil
}

func (x *xCS) encryptAEAD(dst, src []byte, ct uint8) ([]byte, error) {

	/*
		var aad []byte
		var nonce []byte
		var sk suite.SeshKeys

		// AAD build
		myself := systema.MyName()
		header := tlssl.TLSHeadPacket(&tlssl.TLSHeader{
			ContentType: tlssl.ContentTypeType(ct),
			Version:     tlssl.TLS_VERSION1_2,
			Len:         len(src),
		})

		aad = make([]byte, 0, int(reflect.TypeOf(x.seqNum).Size())+len(header))
		aad = binary.BigEndian.AppendUint64(aad, x.seqNum)
		aad = append(aad, header...)

		// Nonce build
		nonce = make([]byte, 0, len(x.keys.IV)+_EXPLICIT_NONCED)
		nonce = append(nonce, x.keys.IV...)
		nonce = binary.BigEndian.AppendUint64(nonce, x.aeadNonceSeed+x.seqNum)

		// SK
		sk.HKey = aad
		sk.IV = nonce
		sk.AEAD = x.aead
		cipherText, err := x.cipherSuite.Cipher(dst, src, &sk)
		if err != nil {
			return nil, fmt.Errorf("%v: %v", myself, err)
		}

		return cipherText, nil
	*/

	return nil, fmt.Errorf("Evolucion")
}
