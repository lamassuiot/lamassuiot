package services

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	idOne        = "0190a6c4-7f3e-4b2a-9c1d-3e5f6a7b8c01"
	idTwo        = "0190a6c4-7f3e-4b2a-9c1d-3e5f6a7b8c02"
	idThree      = "0190a6c4-7f3e-4b2a-9c1d-3e5f6a7b8c03"
	idFour       = "0190a6c4-7f3e-4b2a-9c1d-3e5f6a7b8c04"
	skiNamed     = "a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0"
	digestOne    = "1111111111111111111111111111111111111111111111111111111111111111"
	digestShared = "2222222222222222222222222222222222222222222222222222222222222222"
)

// identifierFixture: one key per engine, a digest held by two engines, an alias on two keys (data from before aliases
// were unique) and the 3.8 name of the first key.
func identifierFixture() *memKMSRepo {
	repo := newMemKMSRepo()
	repo.add(&models.Key{ID: idOne, Digest: digestOne, EngineID: "e1", EngineKeyID: digestOne, HasPrivateKey: true, Aliases: []string{"alias-one"}})
	repo.add(&models.Key{ID: idTwo, Digest: digestShared, EngineID: "e1", EngineKeyID: digestShared, HasPrivateKey: true, Aliases: []string{"twice"}})
	repo.add(&models.Key{ID: idThree, Digest: digestShared, EngineID: "e2", EngineKeyID: digestShared, HasPrivateKey: true})
	repo.add(&models.Key{ID: idFour, Digest: digestOne, EngineID: "e2", EngineKeyID: "other", HasPrivateKey: true, Aliases: []string{"twice"}})
	repo.legacy["e1|"+skiNamed] = idOne
	return repo
}

func TestGetKeyResolvesIdentifiers(t *testing.T) {
	ctx := context.Background()
	svc := newTestKMSWith(t, identifierFixture(), namedEngine{"e1", newSpyBackendEngine()})

	cases := map[string]struct {
		identifier string
		wantID     string
		wantErr    error
	}{
		"an id":                               {idOne, idOne, nil},
		"an id in uppercase":                  {strings.ToUpper(idOne), idOne, nil},
		"an id nobody has":                    {"0190a6c4-7f3e-4b2a-9c1d-3e5f6a7b8c99", "", errs.ErrKeyNotFound},
		"a digest held by one engine and ...": {digestOne, "", errs.ErrKeyEngineRequired},
		"a digest held by two engines":        {digestShared, "", errs.ErrKeyEngineRequired},
		"a PKCS#11 URI with the id":           {"pkcs11:token-id=e1;id=" + idOne + ";type=private", idOne, nil},
		"a PKCS#11 URI of another engine":     {"pkcs11:token-id=e2;id=" + idOne + ";type=private", "", errs.ErrKeyNotFound},
		"a PKCS#11 URI stored before C2":      {"pkcs11:token-id=e1;id=" + skiNamed + ";type=private", idOne, nil},
		"a PKCS#11 URI with the engine name":  {"pkcs11:token-id=e2;id=other;type=private", idFour, nil},
		// A native engine (N1, N2) holds a key under its object id, not its digest: the digest in id= still names the copy
		// of that engine, as the digest of a URI stored before C2 did.
		"a PKCS#11 URI with the digest of the engine's copy": {"pkcs11:token-id=e2;id=" + digestOne + ";type=private", idFour, nil},
		"a PKCS#11 URI that does not parse":                  {"pkcs11:id=x", "", errs.ErrValidateBadRequest},
		"a bare engine name no longer resolves":              {skiNamed, "", errs.ErrKeyNotFound},
		"an alias":                                           {"alias-one", idOne, nil},
		"an alias on two keys":                               {"twice", "", errs.ErrKeyAliasAmbiguous},
		"nothing":                                            {"nothing", "", errs.ErrKeyNotFound},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			key, err := svc.GetKey(ctx, services.GetKeyInput{Identifier: c.identifier})
			if c.wantErr != nil {
				require.ErrorIs(t, err, c.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, c.wantID, key.ID)
		})
	}
}

func TestUpdateKeyAliasesRefusesIdentifierShapesAndTakenAliases(t *testing.T) {
	ctx := context.Background()
	repo := identifierFixture()
	svc := newTestKMSWith(t, repo, namedEngine{"e1", newSpyBackendEngine()})

	update := func(alias string, op models.PatchOp) error {
		_, err := svc.UpdateKeyAliases(ctx, services.UpdateKeyAliasesInput{
			ID:      idOne,
			Patches: []models.PatchOperation{{Op: op, Path: "/-", Value: alias}},
		})
		return err
	}

	for name, alias := range map[string]string{
		"an id":                 "0190a6c4-7f3e-7b2a-9c1d-3e5f6a7b8c77",
		"an id in uppercase":    "0190A6C4-7F3E-7B2A-9C1D-3E5F6A7B8C77",
		"a digest":              strings.Repeat("56", 32),
		"a digest in uppercase": strings.Repeat("AB", 32),
		"a pkcs11 URI":          "pkcs11:token-id=e1;id=x;type=private",
		"the id of another key": idTwo,
	} {
		for _, op := range []models.PatchOp{models.PatchAdd, models.PatchReplace} {
			t.Run(name+"/"+string(op), func(t *testing.T) {
				before := repo.updates
				require.ErrorIs(t, update(alias, op), errs.ErrKeyAliasReservedFormat)
				require.Equal(t, before, repo.updates, "a refused alias is not stored")
			})
		}
	}

	t.Run("an alias another key has", func(t *testing.T) {
		require.ErrorIs(t, update("twice", models.PatchAdd), errs.ErrKeyAliasExists)
	})

	t.Run("an ordinary alias is accepted", func(t *testing.T) {
		before := repo.updates
		require.NoError(t, update("signing-key-2026", models.PatchAdd))
		require.Equal(t, before+1, repo.updates)
	})
}

// A public key finds every key that holds it, in any engine, by digest.
func TestGetKeysByPublicKeyFindsEveryCopyByDigest(t *testing.T) {
	ctx := context.Background()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	dig, err := chelpers.PublicKeyDigest(&priv.PublicKey)
	require.NoError(t, err)

	repo := newMemKMSRepo()
	repo.add(&models.Key{ID: idOne, Digest: dig, EngineID: "e1", EngineKeyID: dig, HasPrivateKey: true})
	repo.add(&models.Key{ID: idTwo, Digest: dig, EngineID: "e2", EngineKeyID: skiNamed, HasPrivateKey: true})
	repo.add(&models.Key{ID: idThree, Digest: digestOne, EngineID: "e1", EngineKeyID: digestOne, HasPrivateKey: true})
	svc := newTestKMSWith(t, repo, namedEngine{"e1", newSpyBackendEngine()})

	ids := func(keys []*models.Key) []string {
		out := []string{}
		for _, k := range keys {
			out = append(out, k.ID)
		}
		return out
	}

	keys, err := svc.GetKeysByPublicKey(ctx, services.GetKeysByPublicKeyInput{PublicKey: &priv.PublicKey})
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{idOne, idTwo}, ids(keys), "without an engine, every copy")

	keys, err = svc.GetKeysByPublicKey(ctx, services.GetKeysByPublicKeyInput{PublicKey: &priv.PublicKey, EngineID: "e2"})
	require.NoError(t, err)
	assert.Equal(t, []string{idTwo}, ids(keys), "with an engine, its copy whatever its engine reference")

	keys, err = svc.GetKeysByPublicKey(ctx, services.GetKeysByPublicKeyInput{PublicKey: &priv.PublicKey, EngineID: "e3"})
	require.NoError(t, err)
	assert.Empty(t, keys)
}
