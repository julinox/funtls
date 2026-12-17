package cipherspec

import (
	"fmt"

	"github.com/julinox/funtls/tlssl"
	"github.com/julinox/funtls/tlssl/suite"
)

type CipherSpecCfg struct {
	RW         int
	ProtecMode int
	SeshKeys   *tlssl.Keys
}

type xSpec struct {
	pMode  int
	seqNum uint64
	keys   *tlssl.Keys
}

func NewCipherSpec2(cs suite.Suite, cfg *CipherSpecCfg) (CipherSpec, error) {

	var err error
	var newSpec xSpec

	if cfg == nil {
		return nil, fmt.Errorf("nil spec config")
	}

	if err = cfgCheck1(cs, cfg.SeshKeys); err != nil {
		return nil, err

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

	return nil, fmt.Errorf("ENC-SPEC2 WIP")
}

func (x *xSpec) DecryptRec(dst, src []byte) ([]byte, error) {

	fmt.Printf("SRC: %x\n", src)
	return nil, fmt.Errorf("DEC-SPEC2 WIP")
}

func cfgCheck1(st suite.Suite, keys *tlssl.Keys) error {

	if st == nil {
		return fmt.Errorf("nil suite")
	}

	if keys == nil {
		return fmt.Errorf("nil Keys")
	}

	if len(keys.Key) != st.Info().KeySize {
		return fmt.Errorf("Key sz mismatch")
	}
	if len(keys.IV) != st.Info().IVSize {
		return fmt.Errorf("IV-Key sz mismatch")
	}

	if len(keys.Hkey) != st.Info().KeySizeHMAC {
		return fmt.Errorf("HKey sz mismatch")
	}

	return nil
}

func cfgCheck2() error {

	return nil
}
