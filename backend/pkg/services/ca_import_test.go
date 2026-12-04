package services

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"reflect"
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	coreservices "github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

// Only the repository operations used by ImportCA are implemented. In particular,
// child discovery matches both issuer subject and stored AKI, as the SQL store does.
type importCARepo struct {
	storage.CACertificatesRepo
	cas          map[string]models.CACertificate
	lookupErr    error
	insertErr    error
	updateErr    error
	childErr     error
	insertCalls  int
	childQueries int
}

func (repo *importCARepo) Insert(_ context.Context, ca *models.CACertificate) (*models.CACertificate, error) {
	repo.insertCalls++
	if repo.insertErr != nil {
		return nil, repo.insertErr
	}
	repo.cas[ca.ID] = *ca
	return ca, nil
}

func (repo *importCARepo) Update(ctx context.Context, ca *models.CACertificate) (*models.CACertificate, error) {
	if repo.updateErr != nil {
		return nil, repo.updateErr
	}
	repo.cas[ca.ID] = *ca
	return ca, nil
}

func (repo *importCARepo) SelectExistsByID(_ context.Context, id string) (bool, *models.CACertificate, error) {
	if repo.lookupErr != nil {
		return false, nil, repo.lookupErr
	}
	ca, exists := repo.cas[id]
	if !exists {
		return false, nil, nil
	}
	return true, &ca, nil
}

func (repo *importCARepo) SelectExistsBySerialNumber(_ context.Context, serialNumber string) (bool, *models.CACertificate, error) {
	if repo.lookupErr != nil {
		return false, nil, repo.lookupErr
	}
	for _, ca := range repo.cas {
		if ca.Certificate.SerialNumber == serialNumber {
			return true, &ca, nil
		}
	}
	return false, nil, nil
}

func (repo *importCARepo) SelectAll(_ context.Context, req storage.StorageListRequest[models.CACertificate]) (string, error) {
	for _, ca := range repo.cas {
		req.ApplyFunc(ca)
	}
	return "", nil
}

func (repo *importCARepo) SelectBySubjectAndSubjectKeyID(ctx context.Context, subject models.Subject, ski string, req storage.StorageListRequest[models.CACertificate]) (string, error) {
	return repo.SelectAll(ctx, storage.StorageListRequest[models.CACertificate]{ApplyFunc: func(ca models.CACertificate) {
		if reflect.DeepEqual(ca.Certificate.Subject, subject) && ca.Certificate.SubjectKeyID == ski {
			req.ApplyFunc(ca)
		}
	}})
}

func (repo *importCARepo) SelectByIssuerAndAuthorityKeyID(ctx context.Context, issuer models.Subject, aki string, req storage.StorageListRequest[models.CACertificate]) (string, error) {
	repo.childQueries++
	if repo.childErr != nil {
		return "", repo.childErr
	}
	return repo.SelectAll(ctx, storage.StorageListRequest[models.CACertificate]{ApplyFunc: func(ca models.CACertificate) {
		if reflect.DeepEqual(ca.Certificate.Issuer, issuer) && ca.Certificate.AuthorityKeyID == aki {
			req.ApplyFunc(ca)
		}
	}})
}

// Certificate persistence is independent of the CA test repository.
type importCertificateRepo struct {
	storage.CertificatesRepo
	certificates map[string]models.Certificate
}

func (repo *importCertificateRepo) SelectExistsBySerialNumber(_ context.Context, serial string) (bool, *models.Certificate, error) {
	cert, ok := repo.certificates[serial]
	if !ok {
		return false, nil, nil
	}
	return true, &cert, nil
}

func (repo *importCertificateRepo) Insert(_ context.Context, cert *models.Certificate) (*models.Certificate, error) {
	repo.certificates[cert.SerialNumber] = *cert
	return cert, nil
}

func (repo *importCertificateRepo) Update(ctx context.Context, cert *models.Certificate) (*models.Certificate, error) {
	return repo.Insert(ctx, cert)
}

type importCAKMS struct {
	coreservices.KMSService
	// importedKey is returned by ImportKey; when nil, ImportKey fails.
	importedKey    *models.Key
	getKeyCalls    int
	importKeyCalls int
	deletedKeys    []string
}

func (kms *importCAKMS) GetKey(context.Context, coreservices.GetKeyInput) (*models.Key, error) {
	kms.getKeyCalls++
	return nil, errs.ErrKeyNotFound
}

// GetKeysByPublicKey is how ImportCA looks for the key of a CA imported without one.
func (kms *importCAKMS) GetKeysByPublicKey(context.Context, coreservices.GetKeysByPublicKeyInput) ([]*models.Key, error) {
	kms.getKeyCalls++
	return nil, nil
}

func (kms *importCAKMS) ImportKey(context.Context, coreservices.ImportKeyInput) (*models.Key, error) {
	kms.importKeyCalls++
	if kms.importedKey == nil {
		return nil, errors.New("unexpected key import")
	}
	key := *kms.importedKey
	return &key, nil
}

func (kms *importCAKMS) UpdateKeyMetadata(context.Context, coreservices.UpdateKeyMetadataInput) (*models.Key, error) {
	key := *kms.importedKey
	return &key, nil
}

// RevokeKey and DestroyKey are how the CA retires the key of a deleted CA (C3 D9): deletedKeys records the destroyed ones.
func (kms *importCAKMS) RevokeKey(_ context.Context, input coreservices.RevokeKeyInput) (*models.Key, error) {
	return &models.Key{ID: input.Identifier, State: "Deactivated"}, nil
}

func (kms *importCAKMS) DestroyKey(_ context.Context, input coreservices.KeyActionInput) (*models.Key, error) {
	kms.deletedKeys = append(kms.deletedKeys, input.Identifier)
	return &models.Key{ID: input.Identifier, State: "Destroyed"}, nil
}

func newImportCAService(t *testing.T) (*CAServiceBackend, *importCARepo) {
	t.Helper()
	repo := &importCARepo{cas: make(map[string]models.CACertificate)}
	logger := logrus.New()
	logger.SetOutput(io.Discard)
	return &CAServiceBackend{caStorage: repo, certStorage: &importCertificateRepo{certificates: map[string]models.Certificate{}}, kmsService: &importCAKMS{}, logger: logrus.NewEntry(logger)}, repo
}

func importCAChain(t *testing.T, omitChildAKI bool) []*x509.Certificate {
	t.Helper()
	var certs []*x509.Certificate
	var parentKey *ecdsa.PrivateKey
	for level := range 3 {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		template := &x509.Certificate{
			SerialNumber:          big.NewInt(int64(level + 1)),
			Subject:               pkix.Name{CommonName: []string{"root", "intermediate", "child"}[level]},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(time.Hour),
			BasicConstraintsValid: true,
			IsCA:                  true,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			SubjectKeyId:          []byte{byte(level + 1)},
		}
		parent := template
		signer := key
		if level == 0 {
			template.AuthorityKeyId = template.SubjectKeyId
		} else {
			parent = certs[level-1]
			signer = parentKey
			if level == 2 && omitChildAKI {
				// Create a valid certificate without AKI to exercise issuer-subject
				// fallback. Go derives AKI from the signing parent's SKI otherwise.
				parentCopy := *parent
				parentCopy.SubjectKeyId = nil
				parent = &parentCopy
			}
		}
		der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signer)
		require.NoError(t, err)
		cert, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		certs = append(certs, cert)
		parentKey = key
	}
	return certs
}

// The stored status follows the validity: a certificate that already expired is imported as EXPIRED, as ImportCertificate does.
func TestImportCAStoresAnExpiredCertificateAsExpired(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(10),
		Subject:               pkix.Name{CommonName: "expired-root"},
		NotBefore:             time.Now().Add(-2 * time.Hour),
		NotAfter:              time.Now().Add(-time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId:          []byte{10},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	svc, repo := newImportCAService(t)
	ca, err := svc.ImportCA(context.Background(), coreservices.ImportCAInput{CACertificate: (*models.X509Certificate)(cert)})
	require.NoError(t, err)
	require.Equal(t, models.StatusExpired, ca.Certificate.Status)
	require.Equal(t, models.StatusExpired, repo.cas[ca.ID].Certificate.Status)
}

func TestImportCAPreservesAuthorityKeyID(t *testing.T) {
	for _, tc := range []struct {
		name         string
		omitChildAKI bool
	}{
		{name: "parent found by AKI"},
		{name: "parent found by issuer subject", omitChildAKI: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, repo := newImportCAService(t)
			chain := importCAChain(t, tc.omitChildAKI)
			var imported []*models.CACertificate
			for _, cert := range chain {
				ca, err := svc.ImportCA(context.Background(), coreservices.ImportCAInput{
					CACertificate: (*models.X509Certificate)(cert),
				})
				require.NoError(t, err)
				require.Equal(t, hex.EncodeToString(cert.AuthorityKeyId), ca.Certificate.AuthorityKeyID)
				require.Equal(t, ca.Certificate.AuthorityKeyID, repo.cas[ca.ID].Certificate.AuthorityKeyID)
				imported = append(imported, ca)
			}
			child := imported[2]
			require.Equal(t, 2, child.Level)
			require.Equal(t, models.IssuerCAMetadata{ID: imported[1].ID, SN: imported[1].Certificate.SerialNumber, Level: 1}, child.Certificate.IssuerCAMetadata)
			if !tc.omitChildAKI {
				// VA regeneration uses this value as the issuing CA's SKI.
				require.Equal(t, imported[1].Certificate.SubjectKeyID, child.Certificate.AuthorityKeyID)
				require.NotEqual(t, imported[0].Certificate.SubjectKeyID, child.Certificate.AuthorityKeyID)
			}
		})
	}
}

func TestImportCAReparentsDescendants(t *testing.T) {
	svc, repo := newImportCAService(t)
	chain := importCAChain(t, false)
	ids := map[int]string{}
	for _, index := range []int{1, 2, 0} {
		ca, err := svc.ImportCA(context.Background(), coreservices.ImportCAInput{CACertificate: (*models.X509Certificate)(chain[index])})
		require.NoError(t, err)
		ids[index] = ca.ID
	}
	for level, cert := range chain {
		ca := repo.cas[ids[level]]
		require.Equal(t, level, ca.Level, "level of %s", ca.ID)
		require.Equal(t, hex.EncodeToString(cert.AuthorityKeyId), ca.Certificate.AuthorityKeyID)
		if level > 0 {
			parent := repo.cas[ids[level-1]]
			require.Equal(t, models.IssuerCAMetadata{ID: parent.ID, SN: parent.Certificate.SerialNumber, Level: parent.Level}, ca.Certificate.IssuerCAMetadata)
		}
	}
}

func TestImportCARejectsDuplicateCertificateBeforeKMS(t *testing.T) {
	for _, withKey := range []bool{false, true} {
		t.Run(fmt.Sprintf("withKey=%t", withKey), func(t *testing.T) {
			svc, repo := newImportCAService(t)
			cert := (*models.X509Certificate)(importCAChain(t, false)[0])
			original, err := svc.ImportCA(context.Background(), coreservices.ImportCAInput{CACertificate: cert})
			require.NoError(t, err)
			input := coreservices.ImportCAInput{CACertificate: cert}
			if withKey {
				input.Key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				require.NoError(t, err)
			}
			kms := svc.kmsService.(*importCAKMS)
			keyReads := kms.getKeyCalls
			duplicate, err := svc.ImportCA(context.Background(), input)
			require.ErrorIs(t, err, errs.ErrCAAlreadyExists)
			require.Nil(t, duplicate)
			require.Equal(t, 1, repo.insertCalls)
			require.Len(t, repo.cas, 1)
			require.Equal(t, *original, repo.cas[original.ID])
			require.Equal(t, keyReads, kms.getKeyCalls)
			require.Zero(t, kms.importKeyCalls)
		})
	}
}

func TestImportCAPropagatesIDLookupError(t *testing.T) {
	svc, repo := newImportCAService(t)
	repo.lookupErr = errors.New("CA storage unavailable")
	ca, err := svc.ImportCA(context.Background(), coreservices.ImportCAInput{
		CACertificate: (*models.X509Certificate)(importCAChain(t, false)[0]),
	})
	require.ErrorIs(t, err, repo.lookupErr)
	require.Nil(t, ca)
	require.Zero(t, repo.insertCalls)
	require.Zero(t, svc.kmsService.(*importCAKMS).getKeyCalls)
}

func TestImportCAGeneratesUniqueIDs(t *testing.T) {
	svc, repo := newImportCAService(t)
	chain := importCAChain(t, false)
	var ids []string
	for _, cert := range chain[:2] {
		ca, err := svc.ImportCA(context.Background(), coreservices.ImportCAInput{
			CACertificate: (*models.X509Certificate)(cert),
		})
		require.NoError(t, err)
		require.NotEmpty(t, ca.ID)
		ids = append(ids, ca.ID)
	}
	require.NotEqual(t, ids[0], ids[1])
	require.Len(t, repo.cas, 2)
}

func TestImportCAStopsOnInsertFailureAndAllowsRetry(t *testing.T) {
	svc, repo := newImportCAService(t)
	repo.insertErr = errors.New("insert failed")
	input := coreservices.ImportCAInput{
		CACertificate: (*models.X509Certificate)(importCAChain(t, false)[0]),
	}
	ca, err := svc.ImportCA(context.Background(), input)
	require.ErrorIs(t, err, repo.insertErr)
	require.Nil(t, ca)
	require.Empty(t, repo.cas)
	require.Zero(t, repo.childQueries, "a failed insert must not trigger reparenting")
	repo.insertErr = nil
	ca, err = svc.ImportCA(context.Background(), input)
	require.NoError(t, err)
	require.NotEmpty(t, ca.ID)
}

func TestImportCAKeepsImportedKeyWhenInsertFails(t *testing.T) {
	// The imported key may be referenced by other certificates, so a failed
	// import must never delete it.
	for _, insertErr := range []error{errs.ErrCAAlreadyExists, errors.New("insert failed")} {
		t.Run(insertErr.Error(), func(t *testing.T) {
			svc, repo := newImportCAService(t)
			kms := svc.kmsService.(*importCAKMS)
			kms.importedKey = &models.Key{ID: "imported", EngineID: "engine", PKCS11URI: "pkcs11:token-id=engine;id=imported;type=private"}
			// ImportCA rejects a key that does not match the certificate before importing it.
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			require.NoError(t, err)
			template := &x509.Certificate{
				SerialNumber:          big.NewInt(1),
				Subject:               pkix.Name{CommonName: "root"},
				NotBefore:             time.Now().Add(-time.Hour),
				NotAfter:              time.Now().Add(time.Hour),
				BasicConstraintsValid: true,
				IsCA:                  true,
				KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			}
			der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
			require.NoError(t, err)
			cert, err := x509.ParseCertificate(der)
			require.NoError(t, err)
			repo.insertErr = insertErr
			_, err = svc.ImportCA(context.Background(), coreservices.ImportCAInput{
				CACertificate: (*models.X509Certificate)(cert), Key: key,
			})
			require.ErrorIs(t, err, insertErr)
			require.Equal(t, 1, kms.importKeyCalls)
			require.Empty(t, kms.deletedKeys)
		})
	}
}

func TestImportCASucceedsWhenReparentingFails(t *testing.T) {
	// The CA is stored before its children are reparented. Returning an error
	// there would make a retry fail with ErrCAAlreadyExists.
	for _, tc := range []struct {
		name      string
		childErr  error
		updateErr error
	}{
		{name: "child lookup fails", childErr: errors.New("lookup failed")},
		{name: "child update fails", updateErr: errors.New("update failed")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, repo := newImportCAService(t)
			chain := importCAChain(t, false)
			intermediate, err := svc.ImportCA(context.Background(), coreservices.ImportCAInput{
				CACertificate: (*models.X509Certificate)(chain[1]),
			})
			require.NoError(t, err)
			orphan := repo.cas[intermediate.ID]
			repo.childErr, repo.updateErr = tc.childErr, tc.updateErr
			root, err := svc.ImportCA(context.Background(), coreservices.ImportCAInput{
				CACertificate: (*models.X509Certificate)(chain[0]),
			})
			require.NoError(t, err)
			require.Equal(t, *root, repo.cas[root.ID])
			require.Equal(t, orphan, repo.cas[intermediate.ID], "a failed reparenting must not change the child")
		})
	}
}

func TestImportCARejectsDifferentCertificateWithAnExistingSerial(t *testing.T) {
	svc, repo := newImportCAService(t)
	original := importCAChain(t, false)[0]
	stored, err := svc.ImportCA(context.Background(), coreservices.ImportCAInput{CACertificate: (*models.X509Certificate)(original)})
	require.NoError(t, err)
	collision := importCAChain(t, false)[0] // A different key/certificate with the same serial.
	require.Equal(t, original.SerialNumber, collision.SerialNumber)
	ca, err := svc.ImportCA(context.Background(), coreservices.ImportCAInput{CACertificate: (*models.X509Certificate)(collision)})
	require.ErrorIs(t, err, errs.ErrValidateBadRequest)
	require.Nil(t, ca)
	require.Len(t, repo.cas, 1)
	require.Equal(t, *stored, repo.cas[stored.ID])
}
