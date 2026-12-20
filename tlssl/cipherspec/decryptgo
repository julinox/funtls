package cipherspec

import (
	"encoding/binary"
	"fmt"
	"reflect"

	"crypto/hmac"

	"github.com/julinox/funtls/systema"
	"github.com/julinox/funtls/tlssl"
	"github.com/julinox/funtls/tlssl/suite"
)

// opaque is the final decrypted data (without the TLS header)
// The name 'opaque' comes from RFC 5246, section 6.2.1 (struct TLSPlaintext{)
func (x *xCS) decryptRec(dst []byte, src []byte) ([]byte, error) {

	/*var err error
	var opaque []byte
	var tRec *tlssl.TLSRecord

	tRec, err = tlssl.TLSRecordMe(src)
	if err != nil || tRec == nil {
		return nil, fmt.Errorf("TLSRecordMe error: %v", err)
	}

	if x.cipherSuite.Info().CipherMode == names.CIPHER_CBC {
		switch x.macMode {
		case tlssl.MODE_MTE:
			opaque, err = x.decryptMTE(dst, tRec)

		case tlssl.MODE_ETM:
			opaque, err = x.decryptETM(dst, tRec)

		default:
			return nil, fmt.Errorf("unsupported macMode: %v", x.macMode)
		}

	} else if x.cipherSuite.Info().CipherMode == names.CIPHER_AEAD {
		opaque, err = x.decryptAEAD(dst, tRec)

	} else {
		return nil, fmt.Errorf("unsupported CipherType: %v",
			x.cipherSuite.Info().CipherMode)
	}

	return opaque, err*/

	return nil, fmt.Errorf("SPEC-OLD-err2")
}

// Decrypts a TLS record using the MTE (MAC-then-Encrypt) mode.
// It extracts the IV and the ciphertext from the TLS record.
//
// When seqnum is zero it means we are dealing with the FINISHED message
// which (based on observation) has the following implications:
//   - The IV is not present in the record (x.keys.IV is used instead)
//   - The entire message is the ciphertext (again theres no preceding IV).
//   - The first IV-Sized bytes of the decrypted message are random bytes,
//     the rest is HandshakeHeader + verified data + MAC.
//   - The MAC is computed over the HandshakeHeader and the verified data.
func (x *xCS) decryptMTE(dst []byte, tRec *tlssl.TLSRecord) ([]byte, error) {

	var src []byte
	var sCtx suite.SeshKeys

	myself := systema.MyName()
	if len(tRec.Msg) < x.cipherSuite.Info().IVSize+
		x.cipherSuite.Info().HashSize {
		return nil, fmt.Errorf("Record shorter than IV+Hash size: %v", myself)
	}

	if x.seqNum == 0 {
		sCtx.IV = x.keys.IV
		src = tRec.Msg
	} else {
		sCtx.IV = tRec.Msg[:x.cipherSuite.Info().IVSize]
		src = tRec.Msg[x.cipherSuite.Info().IVSize:]
	}

	sCtx.Key = x.keys.Key
	clearText, err := x.cipherSuite.CipherNot(dst, src, &sCtx)
	if err != nil {
		return nil, fmt.Errorf("%v: %v", myself, err)
	}

	if len(clearText) < x.cipherSuite.Info().HashSize {
		return nil, fmt.Errorf("short data on deciphering(%v)", myself)
	}

	boundary := len(clearText) - x.cipherSuite.Info().HashSize
	givenMAC := clearText[boundary:]
	plainText := clearText[:boundary]
	if x.seqNum == 0 {
		plainText = plainText[x.cipherSuite.Info().IVSize:]
	}

	computedMAC, err := x.macintosh(plainText, uint8(tRec.Header.ContentType))
	if err != nil {
		return nil, fmt.Errorf("%v: %v", myself, err)
	}

	if !hmac.Equal(givenMAC, computedMAC) {
		return nil, fmt.Errorf("MAC mismatch(%v)", myself)
	}

	return plainText, nil
}

func (x *xCS) decryptETM(dst []byte, tRec *tlssl.TLSRecord) ([]byte, error) {

	var src []byte //1
	var sk suite.SeshKeys

	myself := systema.MyName()
	if len(tRec.Msg) < x.cipherSuite.Info().IVSize+
		x.cipherSuite.Info().HashSize {
		return nil, fmt.Errorf("Record shorter than IV+Hash size: %v", myself)
	}

	givenMAC := tRec.Msg[len(tRec.Msg)-x.cipherSuite.Info().HashSize:]
	record := tRec.Msg[:len(tRec.Msg)-x.cipherSuite.Info().HashSize]
	if x.seqNum == 0 {
		sk.IV = x.keys.IV
		src = record
	} else {
		sk.IV = tRec.Msg[:x.cipherSuite.Info().IVSize]
		src = record[x.cipherSuite.Info().IVSize:]
	}

	computedMAC, err := x.macintosh(record, uint8(tRec.Header.ContentType))
	if err != nil {
		return nil, fmt.Errorf("%v: %v", myself, err)
	}

	if !hmac.Equal(givenMAC, computedMAC) {
		return nil, fmt.Errorf("MAC mismatch(%v)", myself)
	}

	sk.Key = x.keys.Key
	clearText, err := x.cipherSuite.CipherNot(dst, src, &sk)
	if err != nil {
		return nil, fmt.Errorf("%v: %v", myself, err)
	}

	if x.seqNum == 0 {
		return clearText[x.cipherSuite.Info().IVSize:], nil
	}

	return clearText, nil
}

// The AAD length is wrong: it counts the explicit nonce and the tag. It is
// not subtracted here because both sizes are cipher-suite dependent; the
// correction is delegated to the suite.
func (x *xCS) decryptAEAD(dst []byte, tRec *tlssl.TLSRecord) ([]byte, error) {

	var aad []byte
	var sk suite.SeshKeys

	myself := systema.MyName()
	header := tlssl.TLSHeadPacket(tRec.Header)
	aad = make([]byte, 0, int(reflect.TypeOf(x.seqNum).Size())+len(header))
	aad = binary.BigEndian.AppendUint64(aad, x.seqNum)
	aad = append(aad, header...)

	// Sesh keys setting
	sk.AEAD = x.aead
	sk.HKey = aad
	sk.IV = x.keys.IV
	clearText, err := x.cipherSuite.CipherNot(dst, tRec.Msg, &sk)
	if err != nil {
		return nil, fmt.Errorf("%v: %v", myself, err)
	}

	return clearText, nil
}
