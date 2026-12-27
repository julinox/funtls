package ciphersuites

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"fmt"
	"strings"

	kex "github.com/julinox/funtls/tlssl/keyexchange"
	"github.com/julinox/funtls/tlssl/names"
	stt "github.com/julinox/funtls/tlssl/suite"
)

var sigAlgToSchemes = map[x509.SignatureAlgorithm][]uint16{
	x509.SHA256WithRSA:    {names.RSA_PKCS1_SHA256, names.RSA_PSS_RSAE_SHA256},
	x509.SHA384WithRSA:    {names.RSA_PKCS1_SHA384, names.RSA_PSS_RSAE_SHA384},
	x509.SHA512WithRSA:    {names.RSA_PKCS1_SHA512, names.RSA_PSS_RSAE_SHA512},
	x509.ECDSAWithSHA256:  {names.ECDSA_SECP256R1_SHA256},
	x509.ECDSAWithSHA384:  {names.ECDSA_SECP384R1_SHA384},
	x509.ECDSAWithSHA512:  {names.ECDSA_SECP521R1_SHA512},
	x509.SHA256WithRSAPSS: {names.RSA_PSS_PSS_SHA256},
	x509.SHA384WithRSAPSS: {names.RSA_PSS_PSS_SHA384},
	x509.SHA512WithRSAPSS: {names.RSA_PSS_PSS_SHA512},
	x509.PureEd25519:      {names.ED25519},
}

// Validates if all certs in chain were signed with one
// of the given signature algorithms (SA list). RFC states
// that you must treat the SA list as the list of algorithms
// the peer is capable of handling (remember that validating
// a cert means checking its signature)
func validateChainSignatures(chain []*x509.Certificate, sa []uint16) error {

	if len(chain) == 0 {
		return fmt.Errorf("no chain")
	}

	if len(sa) == 0 {
		return nil
	}

	saMap := saToMapSA(sa)
	for _, cert := range chain {
		valid := false
		for _, scheme := range sigAlgToSchemes[cert.SignatureAlgorithm] {
			if saMap[scheme] {
				valid = true
				break
			}
		}

		if !valid {
			return fmt.Errorf("chain cannot be validated by schemes list")
		}
	}

	return nil
}

func saToMapSA(sa []uint16) map[uint16]bool {

	var mapa map[uint16]bool

	mapa = make(map[uint16]bool)
	for _, a := range sa {
		mapa[a] = true
	}

	return mapa
}

func checkEKU(eku []x509.ExtKeyUsage, ku x509.ExtKeyUsage) bool {

	if len(eku) == 0 {
		return false
	}

	for _, e := range eku {
		if e == ku {
			return true
		}
	}

	return false
}

func matchSniSan(sniList []string, sans []string, cn string) bool {

	if len(sniList) == 0 {
		return true
	}

	sni := sniList[0]
	if sni == "" {
		return true
	}

	for _, san := range sans {
		if sniSanVs(sni, san) {
			return true
		}
	}

	if cn != "" && sniSanVs(sni, cn) {
		return true
	}

	return false
}

func sniSanVs(sni, san string) bool {

	sni = strings.ToLower(strings.TrimSuffix(sni, "."))
	san = strings.ToLower(strings.TrimSuffix(san, "."))
	if !strings.Contains(san, "*") {
		return sni == san
	}

	sniParts := strings.Split(sni, ".")
	sanParts := strings.Split(san, ".")

	// *.example.com
	if sanParts[0] != "*" {
		return false
	}

	// avoid *.com, *.net, etc
	if len(sanParts) < 3 {
		return false
	}

	if len(sniParts) != len(sanParts) {
		return false
	}

	for i := 1; i < len(sanParts); i++ {
		if sniParts[i] != sanParts[i] {
			return false
		}
	}

	return true
}

// Check cert requirements for TLS_RSA_* suites (RSA key exchange)
func rsaCertCheck(cert *x509.Certificate) bool {

	if cert.PublicKeyAlgorithm != x509.RSA {
		return false
	}

	if cert.KeyUsage&x509.KeyUsageKeyEncipherment == 0 {
		return false
	}

	return true
}

// Check cert requirements for TLS_*_RSA_* suites (RSA signature)
func rsaCertSignCheck(cert *x509.Certificate) bool {

	if cert.PublicKeyAlgorithm != x509.RSA {
		return false
	}

	if cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return false
	}

	return true
}

// Check cert requirements for TLS_*_ECDSA_* suites
func ecdsaCertSignCheck(cert *x509.Certificate) bool {

	if cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return false
	}

	if cert.PublicKeyAlgorithm != x509.ECDSA &&
		cert.PublicKeyAlgorithm != x509.Ed25519 {
		return false
	}

	return true
}

// For TLS 1.2 code-point does not really set ECDSA's curve type.
// A code-point with ECDSA (e.g ECDSA_SECP256R1_SHA256) only
// says "i allow ECDSA" but the actual curve must be checked
// against SG list. So that means that there's no code point for
// P-384_SHA-256, instead that can be agreed having
// SECP384R1 in SG with ECDSA_SECP256R1_SHA256 in SA
func ecdsaCertSignMatchSG(sg []uint16, cert *x509.Certificate) bool {

	var curveID uint16

	if cert == nil || cert.PublicKeyAlgorithm != x509.ECDSA {
		return false
	}

	pubKey, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return false
	}

	switch pubKey.Curve {
	case elliptic.P256():
		curveID = names.SECP256R1
	case elliptic.P384():
		curveID = names.SECP384R1
	case elliptic.P521():
		curveID = names.SECP521R1
	default:
		return false
	}

	for _, id := range sg {
		if id == curveID {
			return true
		}
	}

	return false
}

// Match a group from the given list for a given ciphersuite
// return 0 means no match
func selectSG(sg []uint16, kexType int) uint16 {

	if len(sg) == 0 {
		switch kexType {
		case names.KX_DHE:
			return kex.SG_DEFAULT_DHE_GROUP

		case names.KX_ECDHE:
			return kex.SG_DEFAULT_ECDHE_GROUP

		default:
			return 0
		}
	}

	for _, valG := range sg {
		switch kexType {
		case names.KX_DHE:
			if kex.SupportedDHGroups[valG].Enable {
				return valG
			}

		case names.KX_ECDHE:
			if kex.SupportedECDHGroups[valG] {
				return valG
			}

		default:
			return 0
		}
	}

	return 0
}

// Match a signature algorithm from the given list for a given ciphersuite
// return 0 means no match
func selectSA(sa []uint16, suiteAuth int, saSupport map[uint16]bool) uint16 {

	if len(sa) == 0 {
		switch suiteAuth {
		case names.SIG_RSA:
			return uint16(kex.SA_DEFAULT_RSA_ALGO)
		}
	}

	for _, sas := range sa {
		if saSupport[sas] {
			return sas
		}
	}

	return 0
}

func cm1(crit *stt.CertCriteria, chain []*x509.Certificate) bool {

	if len(chain) <= 0 {
		return false
	}

	if !crit.BypassEKU {
		if !checkEKU(chain[0].ExtKeyUsage, x509.ExtKeyUsageAny) &&
			!checkEKU(chain[0].ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
			return false
		}
	}

	if !matchSniSan(crit.Sni, chain[0].DNSNames,
		chain[0].Subject.CommonName) {
		return false
	}

	if err := validateChainSignatures(chain, crit.SA); err != nil {
		return false
	}

	return true
}
