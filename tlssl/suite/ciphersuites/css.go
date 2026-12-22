package ciphersuites

import (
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
