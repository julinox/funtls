package cipherspec

import (
	"fmt"

	"github.com/julinox/funtls/tlssl"
	"github.com/julinox/funtls/tlssl/names"
	"github.com/julinox/funtls/tlssl/suite"
)

type CipherSpecCfg struct {
	RW         int
	ProtecMode int
	SeshKeys   *tlssl.Keys
}

type xSpec struct {
	pMode  int //
	rw     int //
	seqNum uint64
	keys   *tlssl.Keys //
	cs     suite.Suite //
}

func NewCipherSpec2(cs suite.Suite, cfg *CipherSpecCfg) (CipherSpec, error) {

	var err error
	var newSpec xSpec

	if cfg == nil {
		return nil, fmt.Errorf("nil spec config")
	}

	if err = cfgCheck1(cs, cfg); err != nil {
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
		fmt.Println("CREA EL AEAD")
	}
	fmt.Println("P-Mode: ", tlssl.SpecPMode[newSpec.pMode])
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

	return nil, fmt.Errorf("ENC-SPEC2 WIP")
}

func (x *xSpec) DecryptRec(dst, src []byte) ([]byte, error) {

	//x.cs.
	return nil, fmt.Errorf("DEC-SPEC2 WIP")
}

func cfgCheck1(st suite.Suite, cfg *CipherSpecCfg) error {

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
