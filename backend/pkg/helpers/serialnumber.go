package helpers

import (
	"crypto/x509"
	"encoding/hex"
	"math/big"
)

// SerialNumberToHexString converts a big.Int serial number to its hexadecimal string representation.
// It ensures that the output is in lowercase and has an even length by padding with a leading zero if necessary.
func SerialNumberToHexString(n *big.Int) string {
	n = new(big.Int).Abs(n)
	if n.Sign() == 0 {
		return "00"
	}
	return hex.EncodeToString(n.Bytes())
}

// CertificateIdentity identifies a certificate as "<CN>/<serial>" for audit
// attribution. The serial number disambiguates certificates sharing a CN.
func CertificateIdentity(cert *x509.Certificate) string {
	return cert.Subject.CommonName + "/" + SerialNumberToHexString(cert.SerialNumber)
}
