package va

import (
	"context"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ocsp"
)

// A suspected CA key (C3 D1): restricted to CRLSign it stops issuing at once, the KMS refuses to mark it compromised
// while the CA needs it, the final CRL is still signed with it, and once that CRL exists the key is marked compromised
// and the CA deleted.
func TestCompromisedCAKeyFlow(t *testing.T) {
	require.NoError(t, serverTest.BeforeEach())
	ctx := context.Background()
	caSvc, kms := serverTest.CA.Service, serverTest.KMS.Service
	ca, err := initCAForVA(caSvc)
	require.NoError(t, err)
	initial := waitForInitialCRL(t, ca.ID)
	target := services.KeyActionInput{Identifier: ca.Certificate.KeyID}
	compromise := services.RevokeKeyInput{KeyActionInput: target, Reason: kmip.RevocationKeyCompromise}

	restricted, err := kms.RestrictKey(ctx, services.RestrictKeyInput{KeyActionInput: target, Keep: kmip.UsageCRLSign})
	require.NoError(t, err)
	require.Equal(t, int(kmip.UsageCRLSign), restricted.CryptographicUsageMask)

	_, err = generateCertificate(caSvc)
	// the CA reports the KMS error by its text
	require.ErrorContains(t, err, errs.ErrKeyUsageNotAllowed.Error(), "the CA no longer issues certificates with the key")

	_, err = kms.RevokeKey(ctx, compromise)
	require.ErrorIs(t, err, errs.ErrKeyInUse, "the CA still needs the key for its final CRL")

	_, err = caSvc.UpdateCAStatus(ctx, services.UpdateCAStatusInput{CAID: ca.ID, Status: models.StatusRevoked, RevocationReason: ocsp.KeyCompromise})
	require.NoError(t, err)
	final := waitForStatus(t, ca.ID, models.CRLSettingsFinal)
	require.Equal(t, 1, final.LatestCRL.Version.Cmp(initial.LatestCRL.Version.Int), "a final CRL signed with the restricted key")

	compromised, err := kms.RevokeKey(ctx, compromise)
	require.NoError(t, err)
	require.Equal(t, "Compromised", compromised.State)

	require.NoError(t, caSvc.DeleteCA(ctx, services.DeleteCAInput{CAID: ca.ID}))
	require.Equal(t, "DestroyedCompromised", kmsKeyState(t, ca.Certificate))
}
