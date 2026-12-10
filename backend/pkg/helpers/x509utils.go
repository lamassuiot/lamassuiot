// SPDX-License-Identifier: AGPL-3.0-only

package helpers

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/lamassuiot/lamassuiot/v4/engines/crypto/software"
	"github.com/sirupsen/logrus"
)

func FormatHexWithColons(data []byte) string {
	hexParts := make([]string, len(data))
	for i, b := range data {
		hexParts[i] = fmt.Sprintf("%02X", b) // Format each byte as uppercase hex
	}
	return strings.Join(hexParts, ":") // Join with colons
}

// GetSubjectKeyID returns the Subject Key Identifier (SKI) of the given x509 certificate.
// If the SKI is not present in the certificate, it generates one from the public key.
func GetSubjectKeyID(ctx context.Context, logger *logrus.Entry, x509Cert *x509.Certificate) (string, error) {
	certSkid := x509Cert.SubjectKeyId
	if len(certSkid) > 0 {
		return hex.EncodeToString(certSkid), nil
	} else {
		logger.Debugf("certificate %s does not have a Subject Key Identifier. Generating one from the public key", x509Cert.Subject.CommonName)
		skid, err := software.NewSoftwareCryptoEngine(logger).EncodePKIXPublicKeyDigest(ctx, x509Cert.PublicKey)
		if err != nil {
			logger.Errorf("could not encode public key digest for certificate %s: %s", x509Cert.Subject.CommonName, err)
			return "", err
		}
		return skid, nil
	}
}
