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

// A compromised CA key (C3): the KMS refuses to mark it compromised while the CA needs it; revoking the CA stops
// issuance at once while the key stays Active, so the final CRL is still signed with it; once that CRL exists the key is
// marked compromised and the CA deleted.
func TestCompromisedCAKeyFlow(t *testing.T) {
	require.NoError(t, serverTest.BeforeEach())
	ctx := context.Background()
	caSvc, kms := serverTest.CA.Service, serverTest.KMS.Service
	ca, err := initCAForVA(caSvc)
	require.NoError(t, err)
	initial := waitForInitialCRL(t, ca.ID)
	target := services.KeyActionInput{Identifier: ca.Certificate.KeyID}
	compromise := services.RevokeKeyInput{KeyActionInput: target, Reason: kmip.RevocationKeyCompromise}

	_, err = kms.RevokeKey(ctx, compromise)
	require.ErrorIs(t, err, errs.ErrKeyInUse, "the CA still needs the key for its final CRL")

	_, err = caSvc.UpdateCAStatus(ctx, services.UpdateCAStatusInput{CAID: ca.ID, Status: models.StatusRevoked, RevocationReason: ocsp.KeyCompromise})
	require.NoError(t, err)
	_, err = generateCertificate(caSvc)
	// the helper reports the CA error by its text
	require.ErrorContains(t, err, errs.ErrCAStatus.Error(), "a revoked CA no longer issues certificates")

	final := waitForStatus(t, ca.ID, models.CRLSettingsFinal)
	require.Equal(t, 1, final.LatestCRL.Version.Cmp(initial.LatestCRL.Version.Int), "a final CRL signed with the still Active key")

	compromised, err := kms.RevokeKey(ctx, compromise)
	require.NoError(t, err)
	require.Equal(t, "Compromised", compromised.State)

	require.NoError(t, caSvc.DeleteCA(ctx, services.DeleteCAInput{CAID: ca.ID}))
	require.Equal(t, "DestroyedCompromised", kmsKeyState(t, ca.Certificate))
}
