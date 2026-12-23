package cipherspec

import (
	"fmt"

	"github.com/julinox/funtls/tlssl"
	"github.com/julinox/funtls/tlssl/ftbuffer"
	"github.com/julinox/funtls/tlssl/names"
	"github.com/julinox/funtls/tlssl/suite"
)

type xSpec struct {
	pMode       int //
	rw          int //
	seqNum      uint64
	keys        *tlssl.Keys //
	cs          suite.Suite //
	aeadANC     *suite.AncAEAD
	srcPoolBuff *ftbuffer.PoolBuff
}

func NewCipherSpec(cs suite.Suite, cfg *CipherSpecCfg) (CipherSpec, error) {

	var err error
	var newSpec xSpec

	if cfg == nil {
		return nil, fmt.Errorf("nil spec config")
	}

	if err = cfgCheck(cs, cfg); err != nil {
		return nil, err

	}

	newSpec.cs = cs
	newSpec.rw = cfg.RW
	newSpec.keys = cfg.SeshKeys
	newSpec.pMode = cfg.ProtecMode
	if cs.Info().Mac == names.MAC_NONE {
		newSpec.pMode = tlssl.PMODE_AEAD
	}

	if newSpec.pMode == tlssl.PMODE_AEAD {
		if cfg.RW == tlssl.SPEC_WRITE {
			newSpec.aeadANC, err = cs.NewCipherAEAD(newSpec.keys.Key, true)
		} else {
			newSpec.aeadANC, err = cs.NewCipherAEAD(newSpec.keys.Key, false)
		}

		if err != nil {
			return nil, err
		}
	} else {
		newSpec.srcPoolBuff = ftbuffer.NewPoolBuff(tlssl.MALLOCBUFF,
			tlssl.SpecName[newSpec.rw])
	}

	return &newSpec, nil
}

func (x *xSpec) SeqNumber() uint64 {
	return x.seqNum
}

func (x *xSpec) SeqNumIncrement() error {

	if x.seqNum == ^uint64(0) {
		return fmt.Errorf("sequence number overflow")
	}

	x.seqNum++
	return nil
}

func (x *xSpec) EncryptRec(dst, src []byte, ct uint8) ([]byte, error) {

	pt, err := x.cs.ProtectRec(dst, src, ct, x.setSTSpec())
	if err0 := x.SeqNumIncrement(); err0 != nil {
		return nil, err0
	}

	return pt, err
}

func (x *xSpec) DecryptRec(dst, src []byte) ([]byte, error) {

	if err := dataCheck(src); err != nil {
		return nil, err
	}

	pt, err := x.cs.UnprotectRec(dst, src, x.setSTSpec())
	if err0 := x.SeqNumIncrement(); err0 != nil {
		return nil, err0
	}

	return pt, err
}

func (x *xSpec) setSTSpec() *suite.Spec {

	var newStSpec suite.Spec

	newStSpec.ProtecMode = x.pMode
	newStSpec.Key = x.keys.Key
	newStSpec.HKey = x.keys.Hkey
	newStSpec.IV = x.keys.IV
	newStSpec.SeqNum = x.seqNum
	newStSpec.AAEAD = x.aeadANC
	newStSpec.SPoolBuf = x.srcPoolBuff
	return &newStSpec
}

func cfgCheck(st suite.Suite, cfg *CipherSpecCfg) error {

	if st == nil {
		return fmt.Errorf("nil suite")
	}

	if cfg.SeshKeys.Key == nil {
		return fmt.Errorf("nil Keys")
	}

	if len(cfg.SeshKeys.Key) != st.Info().KeySize {
		return fmt.Errorf("Key sz mismatch")
	}
	if len(cfg.SeshKeys.IV) != st.Info().IVSize {
		return fmt.Errorf("IV-Key sz mismatch")
	}

	if len(cfg.SeshKeys.Hkey) != st.Info().KeySizeHMAC {
		return fmt.Errorf("HKey sz mismatch")
	}

	switch cfg.ProtecMode {
	case tlssl.PMODE_MTE, tlssl.PMODE_ETM:
		break
	default:
		return fmt.Errorf("unknow protect mode")
	}

	switch cfg.RW {
	case tlssl.SPEC_READ, tlssl.SPEC_WRITE:
		break
	default:
		return fmt.Errorf("unknow spec role")
	}

	return nil
}

func dataCheck(src []byte) error {

	if len(src) < tlssl.TLS_HEADER_SIZE {
		return fmt.Errorf("Data-len less thant TLS-Header sz")
	}

	head := tlssl.TLSHead(src[:tlssl.TLS_HEADER_SIZE])
	if len(src)-tlssl.TLS_HEADER_SIZE != head.Len {
		return fmt.Errorf("data-len mismatch reported len: %v | %v",
			len(src), head.Len)
	}

	return nil
}
