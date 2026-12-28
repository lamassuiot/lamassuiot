package pkg

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"net/http"
	"strings"
	"time"

	authzconfig "github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/config"
	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/sdk"
)

const (
	internalIdentityCN          = "lms-monolithic-internal"
	internalIdentityPrincipalID = "x509:" + internalIdentityCN
	// superAdminPolicyID is the "SUPER ADMIN" policy shipped in connectors/authz/cmd/preload.
	superAdminPolicyID = "lamassu.a6811b60-5f89-4ce7-badb-78ea234794d3"
)

// internalIdentity is the certificate every internal SDK client of the monolithic
// presents when the authz service is enabled.
type internalIdentity struct {
	cert *x509.Certificate
}

func newInternalIdentity() (*internalIdentity, error) {
	cert, _, err := chelpers.GenerateSelfSignedCA(x509.RSA, 10*365*24*time.Hour, internalIdentityCN)
	if err != nil {
		return nil, err
	}
	return &internalIdentity{cert: cert}, nil
}

// bootstrapEntry declares the authz principal matching the certificate. The
// certificate is self-signed, so it is also its own trust anchor.
func (id *internalIdentity) bootstrapEntry(grantSuperAdmin bool) authzconfig.BootstrapEntry {
	fingerprint := sha256.Sum256(id.cert.Raw)
	entry := authzconfig.BootstrapEntry{
		PrincipalID:   internalIdentityPrincipalID,
		PrincipalName: "Monolithic internal services",
		Description:   "Shared identity of the monolithic's internal service clients",
		PrincipalType: "x509",
		AuthConfig: map[string]any{
			"match_mode": "cn_and_ca",
			"subject_cn": internalIdentityCN,
			"ca_trust": map[string]any{
				"identity_type": "fingerprint",
				"value":         "SHA256:" + strings.ToUpper(hex.EncodeToString(fingerprint[:])),
				"pem":           chelpers.CertificateToPEM(id.cert),
			},
		},
	}
	if grantSuperAdmin {
		entry.PolicyIDs = []string{superAdminPolicyID}
	}
	return entry
}

// wrap makes cli present the certificate as Envoy would forward it, since the
// internal listeners of the monolithic are plain HTTP.
func (id *internalIdentity) wrap(cli *http.Client) *http.Client {
	return sdk.HttpClientWithCustomHeaders(cli, "X-Forwarded-Client-Cert", envoyStyleClientCertHeader([]*x509.Certificate{id.cert}))
}
