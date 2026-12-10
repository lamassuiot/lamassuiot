package services

import (
	"context"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/go-playground/validator/v10"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/lamassuiot/lamassuiot/v4/engines/crypto/software"
	"github.com/sirupsen/logrus"

	"golang.org/x/crypto/ocsp"
)

type CAMiddleware func(services.CAService) services.CAService

var caValidator *validator.Validate

type CAServiceBackend struct {
	service                 services.CAService
	kmsService              services.KMSService
	caStorage               storage.CACertificatesRepo
	certStorage             storage.CertificatesRepo
	issuanceProfilesStorage storage.IssuanceProfileRepo
	vaServerDomains         []string
	allowCascadeDelete      bool
	logger                  *logrus.Entry
	// keyPolicy checks every public key the CA certifies and computes the crypto marks; nil without a KMS (unit tests).
	keyPolicy *keyPolicyGate
}

type CAServiceBuilder struct {
	Logger                 *logrus.Entry
	CAStorage              storage.CACertificatesRepo
	CertificateStorage     storage.CertificatesRepo
	IssuanceProfileStorage storage.IssuanceProfileRepo
	VAServerDomains        []string
	KMSService             services.KMSService
	AllowCascadeDelete     bool
}

func NewCAService(builder CAServiceBuilder) (services.CAService, error) {
	caValidator = validator.New()

	svc := &CAServiceBackend{
		caStorage:               builder.CAStorage,
		certStorage:             builder.CertificateStorage,
		issuanceProfilesStorage: builder.IssuanceProfileStorage,
		vaServerDomains:         builder.VAServerDomains,
		allowCascadeDelete:      builder.AllowCascadeDelete,
		kmsService:              builder.KMSService,
		logger:                  builder.Logger,
	}
	if builder.KMSService != nil {
		svc.keyPolicy = newKeyPolicyGate(builder.KMSService, time.Minute, time.Now)
	}

	svc.service = svc

	return svc, nil
}

func (svc *CAServiceBackend) Close() {
	//no op
}

func (svc *CAServiceBackend) SetService(service services.CAService) {
	svc.service = service
}

func certificateExtensionsFromX509(cert *x509.Certificate) models.CertificateExtensions {
	if cert == nil {
		return models.CertificateExtensions{
			KeyUsage:         models.X509KeyUsage(0),
			ExtendedKeyUsage: []models.X509ExtKeyUsage{},
		}
	}

	extendedKeyUsage := make([]models.X509ExtKeyUsage, 0, len(cert.ExtKeyUsage))
	for _, usage := range cert.ExtKeyUsage {
		extendedKeyUsage = append(extendedKeyUsage, models.X509ExtKeyUsage(usage))
	}

	return models.CertificateExtensions{
		KeyUsage:         models.X509KeyUsage(cert.KeyUsage),
		ExtendedKeyUsage: extendedKeyUsage,
	}
}

func (svc *CAServiceBackend) GetStats(ctx context.Context, input services.GetStatsInput) (*models.CAStats, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	// Validate that status filters are not provided: status is always a distribution
	if input.CAQueryParameters != nil {
		for _, filter := range input.CAQueryParameters.Filters {
			if filter.Field == "status" {
				lFunc.Errorf("status filter is not allowed in GetStats for CA query parameters")
				return nil, errs.ErrValidateBadRequest
			}
		}
	}

	engines, err := svc.kmsService.GetCryptoEngineProvider(ctx)
	if err != nil {
		lFunc.Errorf("could not get engines: %s", err)
		return nil, err
	}

	lFunc.Debugf("got %d engines", len(engines))

	casDistributionPerEngine := map[string]int{}
	for _, engine := range engines {
		lFunc.Debugf("counting CAs controlled by %s engines", engine.ID)
		ctr, err := svc.caStorage.CountByEngineWithFilters(ctx, engine.ID, input.CAQueryParameters)
		if err != nil {
			lFunc.Errorf("could not get CAs for engine %s: %s", engine.ID, err)
			return nil, err
		}
		lFunc.Debugf("got %d CAs", ctr)
		casDistributionPerEngine[engine.ID] = ctr
	}

	casStatus := map[models.CertificateStatus]int{}
	for _, status := range []models.CertificateStatus{models.StatusActive, models.StatusExpired, models.StatusRevoked} {
		lFunc.Debugf("counting CAs in %s status", status)
		// Add status filter to CA query parameters
		statusQueryParams := addStatusFilterToQueryParams(input.CAQueryParameters, status)
		ctr, err := svc.caStorage.CountWithFilters(ctx, statusQueryParams)
		if err != nil {
			lFunc.Errorf("could not count CAs in %s status: %s", status, err)
			return nil, err
		}
		lFunc.Debugf("got %d CAs", ctr)

		casStatus[status] = ctr
	}

	lFunc.Debugf("counting total number of CAs")
	totalCAs, err := svc.caStorage.CountWithFilters(ctx, input.CAQueryParameters)
	if err != nil {
		lFunc.Errorf("could not count total number of CAs: %s", err)
		return nil, err
	}

	return &models.CAStats{
		CACertificatesStats: models.CACertificatesStats{
			TotalCAs:                 totalCAs,
			CAsDistributionPerEngine: casDistributionPerEngine,
			CAsStatus:                casStatus,
		},
	}, nil
}

// GetCertificatesStats counts certificates, in total and per status. It is served by its
// own endpoint so the counts run under the certificate read filter.
func (svc *CAServiceBackend) GetCertificatesStats(ctx context.Context, input services.GetCertificatesStatsInput) (*models.CertificatesStats, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	// Validate that status filters are not provided: status is always a distribution
	if input.QueryParameters != nil {
		for _, filter := range input.QueryParameters.Filters {
			if filter.Field == "status" {
				lFunc.Errorf("status filter is not allowed in GetCertificatesStats")
				return nil, errs.ErrValidateBadRequest
			}
		}
	}

	lFunc.Debugf("counting total number of certificates")
	totalCerts, err := svc.certStorage.CountWithFilters(ctx, input.QueryParameters)
	if err != nil {
		lFunc.Errorf("could not count total number of certificates: %s", err)
		return nil, err
	}

	certStatus := map[models.CertificateStatus]int{}
	for _, status := range []models.CertificateStatus{models.StatusActive, models.StatusExpired, models.StatusRevoked} {
		lFunc.Debugf("counting certificates in %s status", status)
		statusQueryParams := addStatusFilterToQueryParams(input.QueryParameters, status)
		ctr, err := svc.certStorage.CountWithFilters(ctx, statusQueryParams)
		if err != nil {
			lFunc.Errorf("could not count certificates in %s status: %s", status, err)
			return nil, err
		}
		lFunc.Debugf("got %d certificates", ctr)
		certStatus[status] = ctr
	}

	return &models.CertificatesStats{
		TotalCertificates:            totalCerts,
		CertificateDistributionPerCA: map[string]int{},
		CertificateStatus:            certStatus,
	}, nil
}

// addStatusFilterToQueryParams creates a new QueryParameters with the status filter added.
// This is used to count resources by status while preserving other filters.
func addStatusFilterToQueryParams(queryParams *resources.QueryParameters, status models.CertificateStatus) *resources.QueryParameters {
	// If queryParams is nil, create a new one with just the status filter
	if queryParams == nil {
		return &resources.QueryParameters{
			Filters: []resources.FilterOption{
				{
					Field:           "status",
					FilterOperation: resources.EnumEqual,
					Value:           string(status),
				},
			},
		}
	}

	// Create a copy of the existing query parameters
	statusQueryParams := &resources.QueryParameters{
		Filters:      make([]resources.FilterOption, len(queryParams.Filters)+1),
		Sort:         queryParams.Sort,
		PageSize:     queryParams.PageSize,
		NextBookmark: queryParams.NextBookmark,
	}

	// Copy existing filters
	copy(statusQueryParams.Filters, queryParams.Filters)

	// Add the status filter at the end
	statusQueryParams.Filters[len(queryParams.Filters)] = resources.FilterOption{
		Field:           "status",
		FilterOperation: resources.EnumEqual,
		Value:           string(status),
	}

	return statusQueryParams
}

func (svc *CAServiceBackend) GetStatsByCAID(ctx context.Context, input services.GetStatsByCAIDInput) (map[models.CertificateStatus]int, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	// Validate that status filter is not provided in certificate query parameters
	if input.CertificateQueryParameters != nil {
		for _, filter := range input.CertificateQueryParameters.Filters {
			if filter.Field == "status" {
				lFunc.Errorf("status filter is not allowed in GetStatsByCAID")
				return nil, errs.ErrValidateBadRequest
			}
		}
	}

	stats := map[models.CertificateStatus]int{}
	for _, status := range []models.CertificateStatus{models.StatusActive, models.StatusExpired, models.StatusRevoked} {
		lFunc.Debugf("counting certificates in %s status", status)
		// Add status filter to certificate query parameters
		statusQueryParams := addStatusFilterToQueryParams(input.CertificateQueryParameters, status)
		ctr, err := svc.certStorage.CountByCAIDWithFilters(ctx, input.CAID, statusQueryParams)
		if err != nil {
			lFunc.Errorf("could not count certificates in %s status: %s", status, err)
			return nil, err
		}

		lFunc.Debugf("got %d certificates", ctr)
		stats[status] = ctr
	}

	return stats, nil
}

func (svc *CAServiceBackend) ImportCA(ctx context.Context, input services.ImportCAInput) (_ *models.CACertificate, err error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	// Validate IssuanceProfileID exists if provided (required for ImportedWithKey type)
	if input.ProfileID != "" {
		_, err := svc.service.GetIssuanceProfileByID(ctx, services.GetIssuanceProfileByIDInput{
			ProfileID: input.ProfileID,
		})
		if err != nil {
			return nil, err
		}
	}

	// Reject duplicate IDs before importing or binding any private key.
	// Caller-supplied IDs are ignored: CA identity is always assigned here.
	caID := uuid.NewV7().String()

	exists, _, err := svc.caStorage.SelectExistsByID(ctx, caID)
	if err != nil {
		lFunc.Errorf("could not check if CA %s exists: %s", caID, err)
		return nil, err
	}
	if exists {
		lFunc.Errorf("cannot import duplicate CA. CA with ID '%s' already exists", caID)
		return nil, errs.ErrCAAlreadyExists
	}

	caCert := input.CACertificate
	caCertSN := helpers.SerialNumberToHexString(caCert.SerialNumber)

	// Two CAs on one certificate row would share its status and key: revoking or deleting one would
	// revoke the other and delete its key.
	exists, owner, err := svc.caStorage.SelectExistsBySerialNumber(ctx, caCertSN)
	if err != nil {
		lFunc.Errorf("could not check if certificate %s belongs to a CA: %s", caCertSN, err)
		return nil, err
	}
	caCertX509 := (*x509.Certificate)(input.CACertificate)
	if exists {
		if owner.Certificate.Certificate == nil || !(*x509.Certificate)(owner.Certificate.Certificate).Equal(caCertX509) {
			lFunc.Errorf("certificate %s is a different certificate with the serial number of CA '%s'", caCertSN, owner.ID)
			return nil, errs.ErrValidateBadRequest
		}
		lFunc.Errorf("cannot import duplicate CA. Certificate %s already belongs to CA '%s'", caCertSN, owner.ID)
		return nil, errs.ErrCAAlreadyExists
	}

	// Checked before ImportKey: the certificate of a CA must assert basicConstraints cA=TRUE, and a
	// rejected certificate must not leave its key in the KMS.
	if !caCertX509.BasicConstraintsValid || !caCertX509.IsCA {
		lFunc.Errorf("certificate %s - %s cannot be imported as a CA: basicConstraints cA flag is not set", caCertSN, caCert.Subject.CommonName)
		return nil, errs.ErrCANotCA
	}

	skid, err := helpers.GetSubjectKeyID(ctx, lFunc, caCertX509)
	if err != nil {
		lFunc.Errorf("could not get Subject Key Identifier for certificate: %s: %s", caCertX509.Subject.CommonName, err)
		return nil, err
	}

	var importType models.CertificateType
	var key *models.Key

	if input.Key != nil {
		importType = models.CertificateTypeImportedWithKey
		lFunc.Debugf("importing CA %s - %s  private key. CA type: %s", caCertSN, caCert.Subject.CommonName, importType)

		// Checked before ImportKey: a key that does not match the certificate must not reach the KMS.
		signer, ok := input.Key.(crypto.Signer)
		if !ok {
			lFunc.Errorf("unsupported private key type %T for CA %s", input.Key, caCertSN)
			return nil, errs.ErrCAValidCertAndPrivKey
		}
		if pub, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool }); !ok || !pub.Equal(caCertX509.PublicKey) {
			lFunc.Errorf("the private key does not match the public key of CA %s", caCertSN)
			return nil, errs.ErrCAValidCertAndPrivKey
		}

		key, err = svc.kmsService.ImportKey(ctx, services.ImportKeyInput{
			PrivateKey: input.Key,
			EngineID:   input.EngineID,
			Name:       fmt.Sprintf("Key For CA CN=%s (imported)", caCert.Subject.CommonName),
		})
		if err != nil {
			lFunc.Errorf("could not import CA %s private key: %s", caCertSN, err)
			return nil, fmt.Errorf("could not import key: %w", err)
		}

		// The key is not deleted automatically: it may already be referenced by other
		// certificates, so it is left for the operator to remove.
		importedKeyID := key.PKCS11URI
		defer func() {
			if err != nil {
				lFunc.Warnf("CA import failed after importing key %s. Delete the key manually if no CA uses it", importedKeyID)
			}
		}()
	} else {
		// The SKI is whatever the issuer wrote, so the key is looked up by its public key.
		key = discoverCertificateKey(ctx, lFunc, svc.kmsService, caCertX509.PublicKey, input.EngineID)
		if key == nil {
			lFunc.Infof("the KMS does not hold the key of CA %s. Importing it without key", caCertSN)
			importType = models.CertificateTypeImportedWithoutKey
		} else {
			lFunc.Infof("found key %s for CA %s in KMS", key.PKCS11URI, caCertSN)
			importType = models.CertificateTypeManaged
		}
	}

	issuerMeta := models.IssuerCAMetadata{
		ID:    caID,
		SN:    caCertSN,
		Level: 0,
	}
	level := 0

	// Preserve the imported certificate's AKI; the parent's AKI identifies
	// the parent's issuer, not the issuer of this certificate.
	akid := hex.EncodeToString(caCertX509.AuthorityKeyId)

	isSelfSigned := false
	if err := caCertX509.CheckSignatureFrom(caCertX509); err != nil {
		isSelfSigned = false
	} else {
		isSelfSigned = true
	}

	if !isSelfSigned {
		var candidateParentCAs []models.CACertificate

		findParentCAInArray := func(ca *models.X509Certificate, parentCAs []models.CACertificate) *models.CACertificate {
			// Iterate over candidate parent CAs to verify and assign values when found
			for _, parentCA := range parentCAs {
				p := x509.Certificate(*parentCA.Certificate.Certificate)
				c := x509.Certificate(*ca)
				signatureErr := c.CheckSignatureFrom(&p)

				if signatureErr != nil {
					if akid != "" {
						lFunc.Warnf("possible parent CA detected, but failed cryptographic validation: %s", signatureErr)
					}
					continue // Skip if verification fails
				}

				// If the signature is valid, return the parent CA
				return &parentCA
			}

			// If no valid parent CA is found, return nil
			return nil
		}

		// 1st Attempt: Check if the CA is signed by a parent CA using Authority Key Identifier (AKID)
		lFunc.Debugf("checking if CA %s is signed by a parent CA using AKID", input.CACertificate.Subject.CommonName)
		_, err = svc.caStorage.SelectBySubjectAndSubjectKeyID(ctx, chelpers.PkixNameToSubject(input.CACertificate.Issuer), akid,
			storage.StorageListRequest[models.CACertificate]{
				ExhaustiveRun: true,
				ApplyFunc: func(c models.CACertificate) {
					candidateParentCAs = append(candidateParentCAs, c)
				},
			})

		if err != nil {
			lFunc.Errorf("something went wrong while looking up parent CA by AKID %s: %s", akid, err)
			return nil, err
		}

		parentCA := findParentCAInArray(input.CACertificate, candidateParentCAs)
		if parentCA != nil {
			lFunc.Debugf("found parent CA %s with AKID %s", parentCA.ID, parentCA.Certificate.AuthorityKeyID)
			// When verification is successful, update the level and metadata
			level = parentCA.Level + 1
			issuerMeta = models.IssuerCAMetadata{
				ID:    parentCA.ID,
				SN:    parentCA.Certificate.SerialNumber,
				Level: parentCA.Level,
			}
		} else {
			lFunc.Warnf("no parent CA found with AKID %s. Will attempt to find by Issuer Subject", akid)

			// 2nd Attempt: Find all CAs based on the Issuer Subject of the certificate being imported
			candidateParentCAs = []models.CACertificate{}
			_, err = svc.caStorage.SelectAll(ctx, storage.StorageListRequest[models.CACertificate]{
				ExhaustiveRun: true,
				ApplyFunc: func(c models.CACertificate) {
					if chelpers.PkixNameEqual(c.Certificate.Certificate.Subject, input.CACertificate.Issuer) {
						candidateParentCAs = append(candidateParentCAs, c)
					}
				},
			})

			if err != nil {
				lFunc.Errorf("something went wrong while looking up parent CA by issuer subject: %s", err)
				return nil, err
			}

			parentCA = findParentCAInArray(input.CACertificate, candidateParentCAs)
			if parentCA != nil {
				lFunc.Debugf("found parent CA %s with AKID %s", parentCA.ID, parentCA.Certificate.AuthorityKeyID)
				// When verification is successful, update the level and metadata
				level = parentCA.Level + 1
				issuerMeta = models.IssuerCAMetadata{
					ID:    parentCA.ID,
					SN:    parentCA.Certificate.SerialNumber,
					Level: parentCA.Level,
				}
			} else {
				lFunc.Warnf("no parent CA found with Issuer Subject %s in PKI.", input.CACertificate.Issuer.CommonName)
				issuerMeta = models.IssuerCAMetadata{
					ID:    "-",
					SN:    caCertSN,
					Level: -1,
				}
			}
		}

	} else {
		// Verify that the parent CA is in fact the CA that signed the certificate, which is the same as the CA being imported when self-signed
		p := x509.Certificate(*caCert)
		c := x509.Certificate(*caCert)
		err = c.CheckSignatureFrom(&p)
		if err != nil {
			lFunc.Errorf("parent CA did not sign the certificate: %s", err)
			return nil, fmt.Errorf("parent CA did not sign the certificate: %w", err)
		}
	}

	engineID, keyID := "", ""
	if key != nil {
		engineID, keyID = key.EngineID, key.ID
	}

	// The expiration monitor only looks at certificates that are not expired yet, so one that is already expired is
	// stored as such, as ImportCertificate does.
	status := models.StatusActive
	if caCert.NotAfter.Before(time.Now()) {
		status = models.StatusExpired
	}

	marks, err := svc.withCryptoMarks(ctx, nil, caCert.PublicKey)
	if err != nil {
		return nil, err
	}
	ca := &models.CACertificate{
		ID:         caID,
		Metadata:   marks,
		ProfileID:  input.ProfileID,
		CreationTS: time.Now(),
		Level:      level,
		Certificate: models.Certificate{
			SubjectKeyID:        skid,
			AuthorityKeyID:      akid,
			Certificate:         input.CACertificate,
			Extensions:          certificateExtensionsFromX509((*x509.Certificate)(caCert)),
			Status:              status,
			SerialNumber:        helpers.SerialNumberToHexString(caCert.SerialNumber),
			KeyMetadata:         helpers.KeyStrengthMetadataFromCertificate((*x509.Certificate)(caCert)),
			Subject:             chelpers.PkixNameToSubject(caCert.Subject),
			Issuer:              chelpers.PkixNameToSubject(caCert.Issuer),
			ValidFrom:           caCert.NotBefore,
			ValidTo:             caCert.NotAfter,
			RevocationTimestamp: time.Time{},
			Metadata:            maps.Clone(marks),
			Type:                importType,
			IssuerCAMetadata:    issuerMeta,
			EngineID:            engineID,
			KeyID:               keyID,
			IsCA:                true,
		},
	}

	exists, storedCertificate, err := svc.certStorage.SelectExistsBySerialNumber(ctx, ca.Certificate.SerialNumber)
	if err != nil {
		return nil, err
	}
	if !exists {
		storedCertificate, err = svc.certStorage.Insert(ctx, &ca.Certificate)
		// A concurrent import stored the certificate after the checks above. Reusing that row could give
		// two CAs the same certificate, so this import is the duplicate.
		if errors.Is(err, errs.ErrCertificateAlreadyExists) {
			lFunc.Errorf("cannot import duplicate CA. Certificate %s was stored by a concurrent import", caCertSN)
			return nil, errs.ErrCAAlreadyExists
		}
		if err != nil {
			return nil, err
		}
	}
	if storedCertificate.Certificate == nil || !(*x509.Certificate)(storedCertificate.Certificate).Equal(caCertX509) {
		return nil, errs.ErrValidateBadRequest
	}
	// A reused row still holds the previous import's data, for example once DeleteCA released it: this import
	// decides its type and names its own CA as the issuer of a self-signed certificate.
	if exists {
		storedCertificate.Type, storedCertificate.IssuerCAMetadata = importType, issuerMeta
		// The key holds the certificate's public key, so this import links it; a row that already has one keeps it.
		if key != nil {
			if storedCertificate.KeyID == "" {
				storedCertificate.EngineID, storedCertificate.KeyID = key.EngineID, key.ID
			} else if storedCertificate.EngineID != key.EngineID {
				lFunc.Warnf("certificate %s already uses its key in crypto engine %s; the copy in %s is not used", caCertSN, storedCertificate.EngineID, key.EngineID)
			}
		}
		storedCertificate, err = svc.certStorage.Update(ctx, storedCertificate)
		if err != nil {
			return nil, err
		}
	}
	ca.Certificate = *storedCertificate
	ca.CertificateSerialNumber = storedCertificate.SerialNumber

	lFunc.Debugf("insert CA %s in storage engine", caID)
	cert, err := svc.caStorage.Insert(ctx, ca)
	if err != nil {
		lFunc.Errorf("something went wrong while inserting CA '%s' in storage engine: %s", caID, err)
		return nil, err
	}

	// Flag to check if it's the first iteration
	firstIteration := true
	queue := []models.CACertificate{*ca}

	for len(queue) > 0 {
		parent := queue[0]
		queue = queue[1:] // Dequeue

		// In the future if we plan to support Cross Signed certs, it is important not fetching just by AKI,
		// since two cross signed certs (using the same SKI) are signed by different AKIs. Hence, we select by AKI AND Issuer DSN
		var updateErr error
		_, err = svc.caStorage.SelectByIssuerAndAuthorityKeyID(ctx, parent.Certificate.Subject, parent.Certificate.SubjectKeyID, storage.StorageListRequest[models.CACertificate]{
			ExhaustiveRun: true,
			ApplyFunc: func(child models.CACertificate) {
				if updateErr != nil {
					return
				}
				childCertX509 := (*x509.Certificate)(child.Certificate.Certificate)
				isSelfSignedChild := false
				if err := childCertX509.CheckSignatureFrom(childCertX509); err != nil {
					isSelfSignedChild = false
				} else {
					isSelfSignedChild = true
				}

				if !isSelfSignedChild {
					if firstIteration { //Check also with crypto validation to ensure child is actually signed by parent?
						p := x509.Certificate(*parent.Certificate.Certificate)
						c := x509.Certificate(*child.Certificate.Certificate)
						signatureErr := c.CheckSignatureFrom(&p)

						if signatureErr != nil {
							if child.Certificate.AuthorityKeyID != "" {
								lFunc.Warnf("possible child CA detected, but failed cryptographic validation: %s", signatureErr)
							}
							return // if verification fails, "tentative" parent CA did not sign the certificate being imported. skip update
						}
					}

					// We are certain the parent CA did sign the certificate being imported
					child.Level = parent.Level + 1
					child.Certificate.IssuerCAMetadata.ID = parent.ID
					child.Certificate.IssuerCAMetadata.Level = parent.Level
					child.Certificate.IssuerCAMetadata.SN = parent.Certificate.SerialNumber

					// The certificate's issuer metadata and the CA's level have separate stores.
					_, updateErr = svc.certStorage.Update(ctx, &child.Certificate)
					if updateErr != nil {
						return
					}
					_, updateErr = svc.caStorage.Update(ctx, &child)
					if updateErr != nil {
						return
					}

					// Enqueue child for further processing
					queue = append(queue, child)
				}
			},
		})
		// The CA is already stored, so failing here would leave it saved while a
		// retry gets ErrCAAlreadyExists. Reparenting is best effort, as before.
		if err != nil {
			lFunc.Errorf("CA '%s' was imported, but looking up child CAs of '%s' failed: %s", caID, parent.ID, err)
			break
		}
		if updateErr != nil {
			lFunc.Errorf("CA '%s' was imported, but updating child CAs of '%s' failed: %s", caID, parent.ID, updateErr)
			break
		}
		firstIteration = false
	}

	return cert, nil
}

// resolveCAIssuanceProfile resolves the CA issuance profile with the following priority:
// 1. Use inline profile if provided
// 2. Resolve profile by reference ID
// 3. Use hard-coded default
// The resolved profile is validated to ensure SignAsCA=true for CA operations.
func (svc *CAServiceBackend) resolveCAIssuanceProfile(ctx context.Context, lFunc *logrus.Entry, inlineProfile *models.IssuanceProfile, profileID string, defaultValidity *models.Validity) (*models.IssuanceProfile, error) {
	if inlineProfile != nil {
		// Priority 1: Use inline profile if provided
		lFunc.Debugf("using inline CA issuance profile for CA certificate creation")
		inlineCopy := *inlineProfile
		inlineProfile = &inlineCopy
		svc.dropLegacyCryptoEnforcement(ctx, inlineProfile)

		// Validate that inline profile has SignAsCA=true for CA creation
		if !inlineProfile.SignAsCA {
			lFunc.Errorf("inline CA issuance profile must have SignAsCA=true")
			return nil, errs.ErrValidateBadRequest
		}

		return inlineProfile, nil
	}

	if profileID != "" {
		// Priority 2: Resolve profile by reference ID
		profile, err := svc.service.GetIssuanceProfileByID(ctx, services.GetIssuanceProfileByIDInput{
			ProfileID: profileID,
		})
		if err != nil {
			lFunc.Errorf("could not get CA issuance profile %s: %s", profileID, err)
			return nil, err
		}

		lFunc.Debugf("using referenced CA issuance profile %s for CA certificate creation", profileID)

		// Validate that profile is suitable for CA creation
		if !profile.SignAsCA {
			lFunc.Errorf("CA issuance profile %s must have SignAsCA=true", profileID)
			return nil, errs.ErrValidateBadRequest
		}

		return profile, nil
	}

	if defaultValidity == nil {
		lFunc.Errorf("default validity must be provided when no inline or referenced profile is provided")
		return nil, errs.ErrValidateBadRequest
	}
	// Priority 3: Use hard-coded default
	engine := svc.newX509Engine(lFunc)
	caIssuanceProfile := engine.GetDefaultCAIssuanceProfile(ctx, *defaultValidity)
	lFunc.Debugf("using default CA issuance profile for CA certificate creation")

	return &caIssuanceProfile, nil
}

func (svc *CAServiceBackend) CreateCA(ctx context.Context, input services.CreateCAInput) (*models.CACertificate, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	if input.Metadata == nil {
		input.Metadata = map[string]any{}
	}

	caValidator.RegisterStructValidation(createCAValidation, services.CreateCAInput{})
	err := caValidator.Struct(input)
	if err != nil {
		lFunc.Errorf("CreateCAInput struct validation error: %s", err)
		return nil, errs.ErrValidateBadRequest
	}

	// Validate IssuanceProfileID exists
	_, err = svc.service.GetIssuanceProfileByID(ctx, services.GetIssuanceProfileByIDInput{
		ProfileID: input.ProfileID,
	})
	if err != nil {
		return nil, err
	}

	// Resolve CA Issuance Profile (for the CA certificate itself)
	caIssuanceProfile, err := svc.resolveCAIssuanceProfile(ctx, lFunc, input.CAIssuanceProfile, input.CAIssuanceProfileID, &input.CAExpiration)
	if err != nil {
		return nil, err
	}

	// Check if CA already exists
	// Caller-supplied IDs are ignored: CA identity is always assigned here.
	caID := uuid.NewV7().String()

	exists, _, err := svc.caStorage.SelectExistsByID(ctx, caID)
	if err != nil {
		lFunc.Errorf("could not check if CA %s exists: %s", caID, err)
		return nil, err
	}

	if exists {
		lFunc.Errorf("cannot create duplicate CA. CA with ID '%s' already exists:", caID)
		return nil, errs.ErrCAAlreadyExists
	}

	lFunc.Debugf("creating CA with common name: %s", input.Subject.CommonName)

	var ca *x509.Certificate
	var certificate *models.Certificate
	var caLevel int
	var issuerCAMeta models.IssuerCAMetadata

	var key *models.Key

	if input.KeyMetadata.KeyID == "" {
		if input.KeyMetadata.Type == models.KeyTypeAES {
			return nil, fmt.Errorf("%w: a CA needs a signing key, not an AES key", errs.ErrValidateBadRequest)
		}
		// The KMS only applies the system policy; the CA profile is checked here, before a key is generated.
		if err = svc.checkNewKeySpec(ctx, input.KeyMetadata.Type.String(), input.KeyMetadata.Bits, caIssuanceProfile.CryptoProfileID); err != nil {
			lFunc.Errorf("key spec for CA %s refused: %s", input.Subject.CommonName, err)
			return nil, err
		}
		key, err = svc.kmsService.CreateKey(ctx, services.CreateKeyInput{
			Algorithm: input.KeyMetadata.Type.String(),
			Size:      input.KeyMetadata.Bits,
			EngineID:  input.EngineID,
			Name:      fmt.Sprintf("Key For CA CN=%s", input.Subject.CommonName),
		})
		if err != nil {
			lFunc.Errorf("could not create key for CA %s: %s", input.Subject.CommonName, err)
			return nil, err
		}
	} else {
		key, err = svc.kmsService.GetKey(ctx, services.GetKeyInput{
			Identifier: input.KeyMetadata.KeyID,
		})
		if err != nil {
			lFunc.Errorf("could not get key for CA %s: %s", input.Subject.CommonName, err)
			return nil, err
		}
		// Only a key pair signs for a CA (C4 D15): a symmetric key, or a key with its public key only, is refused here
		// rather than when the signer first uses it.
		if !key.HasPrivateKey {
			return nil, fmt.Errorf("%w: key %s has no private key (a %s), a CA needs a signing key", errs.ErrValidateBadRequest, key.ID, key.ObjectType)
		}
	}

	signer := NewKMSCryptoSigner(ctx, *key, svc.kmsService)
	engine := svc.newX509Engine(lFunc)

	var akid string
	// Check if CA is Root (self-signed) or Subordinate (signed by another CA). Non self-signed/root CAs require a parent CA
	if input.ParentID == "" {
		// The SKI of a root CA is the digest of its public key: the engine's reference to the key is opaque (C2).
		akid = key.Digest

		// Root CA. Root CAs can be generate directly
		ca, err = engine.CreateRootCA(ctx, signer, key.Digest, caID, input.Subject, input.CAExpiration, *caIssuanceProfile)
		if err != nil {
			lFunc.Errorf("could not create CA %s certificate: %s", input.Subject.CommonName, err)
			return nil, err
		}

		caLevel = 0
		issuerCAMeta = models.IssuerCAMetadata{
			SN:    helpers.SerialNumberToHexString(ca.SerialNumber),
			ID:    caID,
			Level: 0,
		}
	} else {
		// Subordinate CA. Before creating a subordinate CA, it is required to check if the parent CA exists
		exists, parentCA, err := svc.caStorage.SelectExistsByID(ctx, input.ParentID)
		if err != nil {
			lFunc.Errorf("could not check if parent CA %s exists: %s", input.ParentID, err)
			return nil, err
		}

		if !exists {
			lFunc.Errorf("parent CA %s does not exist", input.ParentID)
			return nil, errs.ErrCANotFound
		}

		akid = parentCA.Certificate.SubjectKeyID

		// Generate a new Key Pair and a CSR for the CA

		subject := pkix.Name{
			CommonName: input.Subject.CommonName,
		}

		if input.Subject.Country != "" {
			subject.Country = []string{input.Subject.Country}
		}
		if input.Subject.Organization != "" {
			subject.Organization = []string{input.Subject.Organization}
		}
		if input.Subject.OrganizationUnit != "" {
			subject.OrganizationalUnit = []string{input.Subject.OrganizationUnit}
		}
		if input.Subject.Locality != "" {
			subject.Locality = []string{input.Subject.Locality}
		}
		if input.Subject.State != "" {
			subject.Province = []string{input.Subject.State}
		}

		entropy := software.NewLamassuEntropy(ctx)

		csrDerBytes, err := x509.CreateCertificateRequest(entropy, &x509.CertificateRequest{
			Subject: subject,
		}, signer)
		if err != nil {
			lFunc.Errorf("could not create CSR for CA %s: %s", input.Subject.CommonName, err)
			return nil, err
		}

		csr, _ := x509.ParseCertificateRequest(csrDerBytes)

		signedCA, err := svc.signCertificate(ctx, services.SignCertificateInput{
			CAID:            input.ParentID,
			CertRequest:     (*models.X509CertificateRequest)(csr),
			IssuanceProfile: caIssuanceProfile,
		}, key, true)
		if err != nil {
			lFunc.Errorf("could not sign CA %s certificate: %s", input.Subject.CommonName, err)
			return nil, err
		}

		ca = (*x509.Certificate)(signedCA.Certificate)
		certificate = signedCA

		// Update the CA level and issuer metadata
		caLevel = parentCA.Level + 1
		issuerCAMeta = models.IssuerCAMetadata{
			SN:    parentCA.Certificate.SerialNumber,
			ID:    parentCA.ID,
			Level: parentCA.Level,
		}
	}

	if certificate == nil {
		marks, err := svc.withCryptoMarks(ctx, nil, ca.PublicKey)
		if err != nil {
			return nil, err
		}
		// Root creation signs directly with the new CA's key.
		certificate, err = svc.certStorage.Insert(ctx, &models.Certificate{
			SubjectKeyID:   key.Digest,
			AuthorityKeyID: akid,
			Certificate:    (*models.X509Certificate)(ca),
			Extensions:     certificateExtensionsFromX509(ca),
			Status:         models.StatusActive,
			SerialNumber:   helpers.SerialNumberToHexString(ca.SerialNumber),
			KeyMetadata: models.KeyStrengthMetadata{
				Type:     input.KeyMetadata.Type,
				Bits:     input.KeyMetadata.Bits,
				Strength: models.KeyStrengthHigh,
			},
			Subject:             input.Subject,
			Issuer:              chelpers.PkixNameToSubject(ca.Issuer),
			ValidFrom:           ca.NotBefore,
			ValidTo:             ca.NotAfter,
			RevocationTimestamp: time.Time{},
			IssuerCAMetadata:    issuerCAMeta,
			Metadata:            marks,
			Type:                models.CertificateTypeManaged,
			EngineID:            key.EngineID,
			KeyID:               key.ID,
			IsCA:                true,
		})
		if err != nil {
			return nil, err
		}
	}
	caMetadata, err := svc.withCryptoMarks(ctx, input.Metadata, ca.PublicKey)
	if err != nil {
		return nil, err
	}
	caCert := models.CACertificate{
		ID: caID, Metadata: caMetadata, ProfileID: input.ProfileID,
		CreationTS: time.Now(), Level: caLevel,
		CertificateSerialNumber: certificate.SerialNumber,
		Certificate:             *certificate,
	}

	lFunc.Debugf("insert CA %s in storage engine", caID)
	return svc.caStorage.Insert(ctx, &caCert)
}

// getCACertificateIfExists retrieves the CA certificate for the given caID if it exists.
// Returns the CA certificate and nil error if found, or nil certificate and ErrCANotFound if not found.
func (svc *CAServiceBackend) getCACertificateIfExists(ctx context.Context, caID string) (*models.CACertificate, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	lFunc.Debugf("checking if CA '%s' exists", caID)
	exists, ca, err := svc.caStorage.SelectExistsByID(ctx, caID)
	if err != nil {
		lFunc.Errorf("something went wrong while checking if CA '%s' exists in storage engine: %s", caID, err)
		return nil, err
	}

	if !exists {
		lFunc.Errorf("CA %s can not be found in storage engine", caID)
		return nil, errs.ErrCANotFound
	}

	return ca, nil
}

// Returned Error Codes:
//   - ErrCANotFound
//     The specified CA can not be found in the Database
//   - ErrValidateBadRequest
//     The required variables of the data structure are not valid.
func (svc *CAServiceBackend) GetCAByID(ctx context.Context, input services.GetCAByIDInput) (*models.CACertificate, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := caValidator.Struct(input)
	if err != nil {
		lFunc.Errorf("GetByIDInput struct validation error: %s", err)
		return nil, errs.ErrValidateBadRequest
	}

	ca, err := svc.getCACertificateIfExists(ctx, input.CAID)
	if err != nil {
		return nil, err
	}

	return ca, nil
}

func (svc *CAServiceBackend) GetCAs(ctx context.Context, input services.GetCAsInput) (string, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	nextBookmark, err := svc.caStorage.SelectAll(ctx, storage.StorageListRequest[models.CACertificate]{
		ExhaustiveRun: input.ExhaustiveRun,
		ApplyFunc:     input.ApplyFunc,
		QueryParams:   input.QueryParameters,
		ExtraOpts:     nil,
	})
	if err != nil {
		lFunc.Errorf("something went wrong while reading all CAs from storage engine: %s", err)
		return "", err
	}

	return nextBookmark, nil
}

func (svc *CAServiceBackend) GetCABySerialNumber(ctx context.Context, input services.GetCABySerialNumberInput) (*models.CACertificate, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := caValidator.Struct(input)
	if err != nil {
		lFunc.Errorf("GetCABySerialNumber struct validation error: %s", err)
		return nil, errs.ErrValidateBadRequest
	}

	lFunc.Debugf("checking if CA '%s' exists", input.SerialNumber)
	exists, ca, err := svc.caStorage.SelectExistsBySerialNumber(ctx, input.SerialNumber)
	if err != nil {
		lFunc.Errorf("something went wrong while checking if CA '%s' exists in storage engine: %s", input.SerialNumber, err)
		return nil, err
	}

	if !exists {
		lFunc.Errorf("CA %s can not be found in storage engine", input.SerialNumber)
		return nil, errs.ErrCANotFound
	}

	return ca, nil
}

func (svc *CAServiceBackend) GetCAsByCommonName(ctx context.Context, input services.GetCAsByCommonNameInput) (string, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	lFunc.Debugf("reading CAs by %s common name", input.CommonName)
	nextBookmark, err := svc.caStorage.SelectByCommonName(ctx, input.CommonName, storage.StorageListRequest[models.CACertificate]{
		ExhaustiveRun: input.ExhaustiveRun,
		ApplyFunc:     input.ApplyFunc,
		QueryParams:   input.QueryParameters,
		ExtraOpts:     nil,
	})
	if err != nil {
		lFunc.Errorf("something went wrong while reading all CAs by Common name %s from storage engine: %s", input.CommonName, err)
		return "", err
	}

	return nextBookmark, err
}

// Returned Error Codes:
//   - ErrCANotFound
//     The specified CA can not be found in the Database
//   - ErrValidateBadRequest
//     The required variables of the data structure are not valid.
//   - ErrCAAlreadyRevoked
//     CA already revoked
func (svc *CAServiceBackend) UpdateCAStatus(ctx context.Context, input services.UpdateCAStatusInput) (*models.CACertificate, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := caValidator.Struct(input)
	if err != nil {
		lFunc.Errorf("UpdateCAStatusInput struct validation error: %s", err)
		return nil, errs.ErrValidateBadRequest
	}

	ca, err := svc.getCACertificateIfExists(ctx, input.CAID)
	if err != nil {
		return nil, err
	}

	if ca.Certificate.Status == models.StatusExpired {
		lFunc.Errorf("cannot update an expired CA certificate")
		return nil, errs.ErrCertificateStatusTransitionNotAllowed
	}

	if ca.Certificate.Status == models.StatusRevoked && ca.Certificate.RevocationReason != ocsp.CertificateHold {
		lFunc.Errorf("cannot update a revoke CA certificate in %s status. Only a revoked CA certificate with reason '6 - CertificateHold' can be unrevoked", ca.Certificate.RevocationReason.String())
		return nil, errs.ErrCertificateStatusTransitionNotAllowed
	}

	wasOnHold := ca.Certificate.Status == models.StatusRevoked && ca.Certificate.RevocationReason == ocsp.CertificateHold
	ca.Certificate.Status = input.Status
	if ca.Certificate.Status == models.StatusRevoked {
		rrb, _ := input.RevocationReason.MarshalText()
		lFunc.Infof("CA %s is being revoked with revocation reason %d - %s", input.CAID, input.RevocationReason, string(rrb))
		ca.Certificate.RevocationReason = input.RevocationReason
		ca.Certificate.RevocationTimestamp = time.Now()
	}
	setSuspendedByCascade(&ca.Certificate, input.SuspendedByCascadeOf)

	lFunc.Debugf("updating the status of CA %s to %s", input.CAID, input.Status)
	_, err = svc.certStorage.Update(ctx, &ca.Certificate)
	if err != nil {
		lFunc.Errorf("could not update CA %s status: %s", input.CAID, err)
		return nil, err
	}

	switch {
	case input.Status == models.StatusRevoked && input.RevocationReason == ocsp.CertificateHold:
		err = svc.holdWhatCAIssued(ctx, ca, lFunc)
	case input.Status == models.StatusRevoked:
		err = svc.revokeWhatCAIssued(ctx, ca, lFunc)
	case wasOnHold:
		err = svc.releaseWhatCAHeld(ctx, ca, lFunc)
	}
	if err != nil {
		return nil, err
	}

	return ca, nil
}

func (svc *CAServiceBackend) UpdateCAProfile(ctx context.Context, input services.UpdateCAProfileInput) (*models.CACertificate, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := caValidator.Struct(input)
	if err != nil {
		lFunc.Errorf("UpdateCAProfileInput struct validation error: %s", err)
		return nil, errs.ErrValidateBadRequest
	}

	ca, err := svc.getCACertificateIfExists(ctx, input.CAID)
	if err != nil {
		return nil, err
	}

	// Validate IssuanceProfileID exists
	_, err = svc.service.GetIssuanceProfileByID(ctx, services.GetIssuanceProfileByIDInput{
		ProfileID: input.ProfileID,
	})
	if err != nil {
		return nil, err
	}

	ca.ProfileID = input.ProfileID

	lFunc.Debugf("updating %s CA profile to %s", input.CAID, input.ProfileID)
	return svc.caStorage.Update(ctx, ca)
}

// Returned Error Codes:
//   - ErrCANotFound
//     The specified CA can not be found in the Database
//   - ErrValidateBadRequest
//     The required variables of the data structure are not valid.
func (svc *CAServiceBackend) UpdateCAMetadata(ctx context.Context, input services.UpdateCAMetadataInput) (*models.CACertificate, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := caValidator.Struct(input)
	if err != nil {
		lFunc.Errorf("UpdateCAMetadataInput struct validation error: %s", err)
		return nil, errs.ErrValidateBadRequest
	}

	ca, err := svc.getCACertificateIfExists(ctx, input.CAID)
	if err != nil {
		return nil, err
	}

	updatedMetadata, err := chelpers.ApplyPatches[map[string]any](ca.Metadata, input.Patches)
	if err != nil {
		lFunc.Errorf("failed to apply patches to metadata for CA '%s': %v", input.CAID, err)
		return nil, err
	}

	ca.Metadata = *updatedMetadata

	lFunc.Debugf("updating %s CA metadata", input.CAID)
	return svc.caStorage.Update(ctx, ca)
}

// caValidatorCADeletionEligibility checks if a CA can be deleted based on its type and status
func (svc *CAServiceBackend) caValidatorCADeletionEligibility(ca *models.CACertificate, lFunc *logrus.Entry) error {
	if ca.Certificate.Type == models.CertificateTypeImportedWithoutKey {
		lFunc.Debugf("ImportedWithoutKey CA can be deleted. Proceeding")
		return nil
	}

	if ca.Certificate.Status == models.StatusExpired || ca.Certificate.Status == models.StatusRevoked {
		lFunc.Debugf("Expired or revoked CA can be deleted. Proceeding")
		return nil
	}

	lFunc.Errorf("CA %s can not be deleted while in status %s", ca.ID, ca.Certificate.Status)
	return errs.ErrCAStatus
}

// forEachSelected calls fn on each entity selectFn lists for the ID id, such as the child CAs of a CA or the
// certificates it issued. Once fn fails, it skips the remaining entities and returns that error.
func forEachSelected[E any](ctx context.Context, selectFn func(context.Context, string, storage.StorageListRequest[E]) (string, error), id string, fn func(*E) error) error {
	var fnErr error
	_, err := selectFn(ctx, id, storage.StorageListRequest[E]{
		ExhaustiveRun: true,
		ApplyFunc: func(e E) {
			if fnErr == nil {
				fnErr = fn(&e)
			}
		},
		QueryParams: &resources.QueryParameters{},
	})
	if err != nil {
		return err
	}
	return fnErr
}

// checkCACanBeDeleted fails if the CA cannot be deleted yet and, with descendants, if one of its descendants cannot
// either, so a cascade delete fails before any change instead of stopping halfway. It returns the caKeySerials of the
// CA.
func (svc *CAServiceBackend) checkCACanBeDeleted(ctx context.Context, ca *models.CACertificate, descendants bool, lFunc *logrus.Entry) ([]string, error) {
	if err := svc.caValidatorCADeletionEligibility(ca, lFunc); err != nil {
		return nil, fmt.Errorf("%w: CA %s cannot be deleted while in status %s", err, ca.ID, ca.Certificate.Status)
	}
	keySerials := svc.caKeySerials(ctx, ca, lFunc)
	if err := svc.checkCAKeyCanBeReleased(ctx, ca, keySerials); err != nil {
		return nil, err
	}
	if descendants {
		err := forEachSelected(ctx, svc.caStorage.SelectByParentCA, ca.ID, func(child *models.CACertificate) error {
			_, err := svc.checkCACanBeDeleted(ctx, child, true, lFunc)
			return err
		})
		if err != nil {
			return nil, err
		}
	}
	return keySerials, nil
}

// revokeWhatCAIssued revokes the child CAs of the CA and the certificates it issued, with cessationOfOperation. A
// child or certificate it cannot revoke is logged and skipped.
func (svc *CAServiceBackend) revokeWhatCAIssued(ctx context.Context, ca *models.CACertificate, lFunc *logrus.Entry) error {
	err := forEachSelected(ctx, svc.caStorage.SelectByParentCA, ca.ID, func(child *models.CACertificate) error {
		lFunc.Infof("Revoking child CA %s (%s) issued by CA %s", child.ID, child.Certificate.Subject.CommonName, ca.ID)
		_, err := svc.service.UpdateCAStatus(ctx, services.UpdateCAStatusInput{
			CAID:             child.ID,
			Status:           models.StatusRevoked,
			RevocationReason: ocsp.CessationOfOperation,
		})
		if err != nil {
			lFunc.Errorf("could not revoke child CA %s issued by CA %s: %s", child.ID, ca.ID, err)
		}
		return nil
	})
	if err != nil {
		lFunc.Errorf("could not select the child CAs of CA %s: %s", ca.ID, err)
		return err
	}

	err = forEachSelected(ctx, svc.certStorage.SelectByCA, ca.ID, func(c *models.Certificate) error {
		lFunc.Infof("Revoking certificate %s issued by CA %s", c.SerialNumber, ca.ID)
		_, err := svc.service.UpdateCertificateStatus(ctx, services.UpdateCertificateStatusInput{
			SerialNumber:     c.SerialNumber,
			NewStatus:        models.StatusRevoked,
			RevocationReason: ocsp.CessationOfOperation,
		})
		if err != nil {
			lFunc.Errorf("could not revoke certificate %s issued by CA %s: %s", c.SerialNumber, ca.ID, err)
		}
		return nil
	})
	if err != nil {
		lFunc.Errorf("could not select the certificates issued by CA %s: %s", ca.ID, err)
	}
	return err
}

// setSuspendedByCascade sets the suspended-by-cascade mark of a certificate whose status changes: only a hold by the
// cascade of the CA caID marks it, and any other status change removes the mark.
func setSuspendedByCascade(cert *models.Certificate, caID string) {
	delete(cert.Metadata, models.CAMetadataSuspendedByCascadeKey)
	if caID == "" || cert.Status != models.StatusRevoked || cert.RevocationReason != ocsp.CertificateHold {
		return
	}
	if cert.Metadata == nil {
		cert.Metadata = map[string]any{}
	}
	cert.Metadata[models.CAMetadataSuspendedByCascadeKey] = caID
}

// holdWhatCAIssued puts on hold the active child CAs of the CA and the active certificates it issued, each marked with
// the CA so that releasing the CA releases them. What is not active, the certificate of the CA itself included (a root
// issues its own), is left as it is. A child or certificate it cannot hold is logged and skipped.
func (svc *CAServiceBackend) holdWhatCAIssued(ctx context.Context, ca *models.CACertificate, lFunc *logrus.Entry) error {
	err := forEachSelected(ctx, svc.caStorage.SelectByParentCA, ca.ID, func(child *models.CACertificate) error {
		if child.Certificate.Status != models.StatusActive {
			return nil
		}
		lFunc.Infof("Holding child CA %s (%s) issued by CA %s", child.ID, child.Certificate.Subject.CommonName, ca.ID)
		_, err := svc.service.UpdateCAStatus(ctx, services.UpdateCAStatusInput{
			CAID:                 child.ID,
			Status:               models.StatusRevoked,
			RevocationReason:     ocsp.CertificateHold,
			SuspendedByCascadeOf: ca.ID,
		})
		if err != nil {
			lFunc.Errorf("could not hold child CA %s issued by CA %s: %s", child.ID, ca.ID, err)
		}
		return nil
	})
	if err != nil {
		lFunc.Errorf("could not select the child CAs of CA %s: %s", ca.ID, err)
		return err
	}

	err = forEachSelected(ctx, svc.certStorage.SelectByCA, ca.ID, func(c *models.Certificate) error {
		if c.Status != models.StatusActive || c.SerialNumber == ca.Certificate.SerialNumber {
			return nil
		}
		lFunc.Infof("Holding certificate %s issued by CA %s", c.SerialNumber, ca.ID)
		_, err := svc.service.UpdateCertificateStatus(ctx, services.UpdateCertificateStatusInput{
			SerialNumber:         c.SerialNumber,
			NewStatus:            models.StatusRevoked,
			RevocationReason:     ocsp.CertificateHold,
			SuspendedByCascadeOf: ca.ID,
		})
		if err != nil {
			lFunc.Errorf("could not hold certificate %s issued by CA %s: %s", c.SerialNumber, ca.ID, err)
		}
		return nil
	})
	if err != nil {
		lFunc.Errorf("could not select the certificates issued by CA %s: %s", ca.ID, err)
	}
	return err
}

// releaseWhatCAHeld reactivates the child CAs and certificates that the hold of the CA put on hold and that are still
// on hold since. A child or certificate it cannot reactivate is logged and skipped.
func (svc *CAServiceBackend) releaseWhatCAHeld(ctx context.Context, ca *models.CACertificate, lFunc *logrus.Entry) error {
	suspendedByCascade := func(c *models.Certificate) bool {
		return c.Status == models.StatusRevoked && c.RevocationReason == ocsp.CertificateHold &&
			c.Metadata[models.CAMetadataSuspendedByCascadeKey] == ca.ID
	}

	err := forEachSelected(ctx, svc.caStorage.SelectByParentCA, ca.ID, func(child *models.CACertificate) error {
		if !suspendedByCascade(&child.Certificate) {
			return nil
		}
		lFunc.Infof("Releasing child CA %s (%s) held by CA %s", child.ID, child.Certificate.Subject.CommonName, ca.ID)
		_, err := svc.service.UpdateCAStatus(ctx, services.UpdateCAStatusInput{CAID: child.ID, Status: models.StatusActive})
		if err != nil {
			lFunc.Errorf("could not release child CA %s held by CA %s: %s", child.ID, ca.ID, err)
		}
		return nil
	})
	if err != nil {
		lFunc.Errorf("could not select the child CAs of CA %s: %s", ca.ID, err)
		return err
	}

	err = forEachSelected(ctx, svc.certStorage.SelectByCA, ca.ID, func(c *models.Certificate) error {
		if !suspendedByCascade(c) {
			return nil
		}
		lFunc.Infof("Releasing certificate %s held by CA %s", c.SerialNumber, ca.ID)
		_, err := svc.service.UpdateCertificateStatus(ctx, services.UpdateCertificateStatusInput{
			SerialNumber: c.SerialNumber,
			NewStatus:    models.StatusActive,
		})
		if err != nil {
			lFunc.Errorf("could not release certificate %s held by CA %s: %s", c.SerialNumber, ca.ID, err)
		}
		return nil
	})
	if err != nil {
		lFunc.Errorf("could not select the certificates issued by CA %s: %s", ca.ID, err)
	}
	return err
}

// handleCascadeOperations handles the cascade deletion or revocation of child CAs and certificates
func (svc *CAServiceBackend) handleCascadeOperations(ctx context.Context, ca *models.CACertificate, cascadeDelete bool, lFunc *logrus.Entry) error {
	if !cascadeDelete {
		// Only a CA imported without its key can be deleted while active. It still operates outside Lamassu, so what
		// it issued stays valid: deleting it only removes it from Lamassu. The stored status can lag behind the
		// expiration until the monitor runs, so ValidTo counts too. A CA that is not valid yet has not expired: it is
		// still to come, so ValidFrom does not count.
		if ca.Certificate.Status == models.StatusActive && !ca.Certificate.ValidTo.Before(time.Now()) {
			lFunc.Infof("CA %s is active: its child CAs and the certificates it issued keep their status", ca.ID)
			return nil
		}
		lFunc.Debugf("cascade delete is disabled, proceeding with child CA and certificate revocation")
		return svc.revokeWhatCAIssued(ctx, ca, lFunc)
	}

	// Check if cascade delete is allowed by configuration
	if !svc.allowCascadeDelete {
		lFunc.Errorf("cascade delete operation requested but not allowed by configuration for CA %s", ca.ID)
		return errs.ErrCascadeDeleteNotAllowed
	}

	lFunc.Debugf("cascade delete is enabled and allowed, proceeding with child CA and certificate deletion")

	// Before any change: a descendant that cannot be deleted yet would stop the cascade halfway.
	err := forEachSelected(ctx, svc.caStorage.SelectByParentCA, ca.ID, func(child *models.CACertificate) error {
		_, err := svc.checkCACanBeDeleted(ctx, child, true, lFunc)
		return err
	})
	if err != nil {
		lFunc.Errorf("CA %s cannot be deleted yet: %s", ca.ID, err)
		return err
	}

	// Children first: the CA is not deleted while one of its children remains.
	err = forEachSelected(ctx, svc.caStorage.SelectByParentCA, ca.ID, func(child *models.CACertificate) error {
		lFunc.Infof("Deleting child CA %s (%s) issued by CA %s", child.ID, child.Certificate.Subject.CommonName, ca.ID)
		if err := svc.service.DeleteCA(ctx, services.DeleteCAInput{CAID: child.ID, CascadeDelete: true}); err != nil {
			lFunc.Errorf("could not delete child CA %s issued by CA %s: %s", child.ID, ca.ID, err)
			return fmt.Errorf("%w: could not delete child CA %s", err, child.ID)
		}
		return nil
	})
	if err != nil {
		return err
	}

	return forEachSelected(ctx, svc.certStorage.SelectByCA, ca.ID, func(c *models.Certificate) error {
		lFunc.Infof("Deleting certificate %s issued by CA %s", c.SerialNumber, ca.ID)
		if err := svc.service.DeleteCertificate(ctx, services.DeleteCertificateInput{SerialNumber: c.SerialNumber}); err != nil {
			lFunc.Errorf("could not delete certificate %s issued by CA %s: %s", c.SerialNumber, ca.ID, err)
		}
		return nil
	})
}

// caCertificateHistory returns a CA's current certificate and the ones it reissued, following each
// certificate's reissued-from link back. The links are metadata users can edit, so a link is only
// followed to a certificate that links back with reissued-as, uses the same key and is not the current
// certificate of a CA: a forged link cannot reach the certificates of another CA sharing the key. The
// walk stops at the first link it does not follow, so a broken link only leaves older certificates out.
func (svc *CAServiceBackend) caCertificateHistory(ctx context.Context, current *models.Certificate, lFunc *logrus.Entry) []*models.Certificate {
	history := []*models.Certificate{current}
	seen := map[string]bool{current.SerialNumber: true}
	for cert := current; ; {
		previous, ok := cert.Metadata[models.CAMetadataReissuedFromKey].(string)
		if !ok || previous == "" || seen[previous] {
			return history
		}
		exists, prev, err := svc.certStorage.SelectExistsBySerialNumber(ctx, previous)
		if err != nil {
			lFunc.Warnf("could not get certificate %s, reissued as %s: %s", previous, cert.SerialNumber, err)
			return history
		}
		if !exists || prev.KeyID != current.KeyID || prev.EngineID != current.EngineID {
			return history
		}
		if reissuedAs, _ := prev.Metadata[models.CAMetadataReissuedAsKey].(string); reissuedAs != cert.SerialNumber {
			return history
		}
		isCurrent, _, err := svc.caStorage.SelectExistsBySerialNumber(ctx, previous)
		if err != nil {
			lFunc.Warnf("could not check whether certificate %s is the current certificate of a CA: %s", previous, err)
			return history
		}
		if isCurrent {
			return history
		}
		history = append(history, prev)
		seen[previous] = true
		cert = prev
	}
}

// caKeySerials are the certificates of a CA that release its key when it is deleted: its current certificate and the
// ones it reissued on the same key. A CA without a key in a crypto engine has none.
func (svc *CAServiceBackend) caKeySerials(ctx context.Context, ca *models.CACertificate, lFunc *logrus.Entry) []string {
	if ca.Certificate.EngineID == "" {
		return nil
	}
	history := svc.caCertificateHistory(ctx, &ca.Certificate, lFunc)
	serials := make([]string, len(history))
	for i, cert := range history {
		serials[i] = cert.SerialNumber
	}
	return serials
}

// checkCAKeyCanBeReleased fails while ACTIVE CRL settings retain the key of the CA: deleting the CA would delete a key a
// CRL still needs. Its own settings fail with errs.ErrCAFinalCRLPending, until the VA issues the final CRL of the CA.
// The settings of another CA that signs with one of its certificates fail with errs.ErrCAKeyHeldByCRLSettings: waiting
// does not release those, so they are reported first. keySerials are the caKeySerials of the CA.
func (svc *CAServiceBackend) checkCAKeyCanBeReleased(ctx context.Context, ca *models.CACertificate, keySerials []string) error {
	if ca.Certificate.EngineID == "" {
		return nil
	}

	holders, err := svc.certStorage.CRLSettingsHoldingKey(ctx, keySerials)
	if err != nil {
		return err
	}
	others := slices.DeleteFunc(slices.Clone(holders), func(id string) bool { return id == ca.ID })
	switch {
	case len(others) > 0:
		return fmt.Errorf("%w: CA %s signs the CRLs of CA %s: change their CRL signer, or delete or revoke them, first",
			errs.ErrCAKeyHeldByCRLSettings, ca.ID, strings.Join(others, ", "))
	case len(holders) == 0:
		return nil
	case ca.Certificate.Status == models.StatusRevoked && ca.Certificate.RevocationReason == models.RevocationReason(ocsp.CertificateHold):
		return fmt.Errorf("%w: CA %s is on hold: revoke it permanently before deleting it", errs.ErrCAFinalCRLPending, ca.ID)
	}
	return fmt.Errorf("%w: CA %s: the VA issues it once it processes the revocation or expiration of the CA, so retry in a few seconds. If it persists, check that the VA and its CRL monitor job are running: the job issues it within an hour if the event was lost",
		errs.ErrCAFinalCRLPending, ca.ID)
}

// retireCAKey retires the key of a deleted CA (C3 D9): it is deactivated, unless it is already Deactivated or
// Compromised, then destroyed in its crypto engine; the KMS keeps its metadata. keySerials are the caKeySerials of the
// CA.
func (svc *CAServiceBackend) retireCAKey(ctx context.Context, ca *models.CACertificate, keySerials []string, lFunc *logrus.Entry) {
	if ca.Certificate.EngineID == "" {
		lFunc.Debugf("no engine ID specified for CA %s, skipping private key deletion", ca.ID)
		return
	}

	// Only the copy held by this CA's engine, not every engine's copy of the same key.
	key, err := certificateKey(ctx, svc.kmsService, ca.Certificate.Certificate.PublicKey, ca.Certificate.EngineID, ca.Certificate.KeyID)
	if err != nil {
		lFunc.Warnf("could not find the private key of CA %s in crypto engine %s: %s", ca.ID, ca.Certificate.EngineID, err)
		return
	}

	// The certificates stay, for the issuer's CRL and OCSP, but no longer use the key.
	if err = svc.certStorage.ReleaseKey(ctx, keySerials); err != nil {
		lFunc.Warnf("could not release the certificates of CA %s from its key, keeping it in crypto engine %s: %s", ca.ID, ca.Certificate.EngineID, err)
		return
	}

	// The KMS refuses to retire a key a CA certificate or ACTIVE CRL settings still use, such as a cross-signed CA's.
	err = retireKey(ctx, svc.kmsService, key)
	switch {
	case errors.Is(err, errs.ErrKeyInUse):
		lFunc.Infof("the key of CA %s is still in use, keeping it in crypto engine %s", ca.ID, ca.Certificate.EngineID)
	case err != nil:
		lFunc.Warnf("could not retire the private key of CA %s in crypto engine %s: %s", ca.ID, ca.Certificate.EngineID, err)
	default:
		lFunc.Debugf("retired the private key of CA %s in crypto engine %s", ca.ID, ca.Certificate.EngineID)
	}
}

// retireKey destroys a key, deactivating it first unless it is already Pre-Active, Deactivated or Compromised (states
// Destroy accepts).
func retireKey(ctx context.Context, kms services.KMSService, key *models.Key) error {
	target := services.KeyActionInput{Identifier: key.ID}
	switch key.State {
	case kmip.StatePreActive.String(), kmip.StateDeactivated.String(), kmip.StateCompromised.String():
	default:
		if _, err := kms.RevokeKey(ctx, services.RevokeKeyInput{KeyActionInput: target, Reason: kmip.RevocationCessationOfOperation}); err != nil {
			return err
		}
	}
	_, err := kms.DestroyKey(ctx, target)
	return err
}

// Returned Error Codes:
//   - ErrCANotFound
//     The specified CA can not be found in the Database
//   - ErrValidateBadRequest
//     The required variables of the data structure are not valid.
//   - ErrCAAlreadyRevoked
//     The CA is revoked and cannot be reissued
//   - ErrCAExpired
//     The CA is expired and cannot be reissued (reserved for future renewal feature)
//   - ErrCAStatus
//     The issuing CA is not active or is outside its validity period
func (svc *CAServiceBackend) ReissueCA(ctx context.Context, input services.ReissueCAInput) (*models.CACertificate, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := caValidator.Struct(input)
	if err != nil {
		lFunc.Errorf("ReissueCAInput struct validation error: %s", err)
		return nil, errs.ErrValidateBadRequest
	}

	// Get the existing CA
	ca, err := svc.getCACertificateIfExists(ctx, input.CAID)
	if err != nil {
		return nil, err
	}

	// Validate CA status
	if ca.Certificate.Status == models.StatusRevoked {
		lFunc.Errorf("CA %s is revoked with reason %s and cannot be reissued", input.CAID, ca.Certificate.RevocationReason.String())
		return nil, errs.ErrCAAlreadyRevoked
	}

	// Check expiration by date in case the status field is not up-to-date
	if ca.Certificate.ValidTo.Before(time.Now()) {
		lFunc.Errorf("CA %s is expired and cannot be reissued", input.CAID)
		return nil, errs.ErrCAExpired
	}

	lFunc.Debugf("reissuing CA certificate for %s", input.CAID)

	// Resolve the subject key once and retain that exact binding in the new certificate.
	subjectKey, err := findCertificateKey(ctx, svc.kmsService, ca.Certificate.Certificate.PublicKey, ca.Certificate.EngineID, ca.Certificate.KeyID)
	if err != nil {
		return nil, err
	}
	signer := NewKMSCryptoSigner(ctx, *subjectKey, svc.kmsService)

	// Calculate validity duration from current certificate
	currentCert := (*x509.Certificate)(ca.Certificate.Certificate)
	validityDuration := currentCert.NotAfter.Sub(currentCert.NotBefore)
	validity := models.Validity{
		Type:     models.Duration,
		Duration: models.TimeDuration(validityDuration),
	}

	// Resolve issuance profile with priority: inline -> by ID -> CA default
	profile, err := svc.resolveCAIssuanceProfile(ctx, lFunc, input.IssuanceProfile, input.IssuanceProfileID, &validity)
	if err != nil {
		return nil, err
	}

	profileCopy := *profile
	profile = &profileCopy

	// Override validity to preserve the original CA's validity duration only if not set
	if profile.Validity.Type == "" {
		profile.Validity = validity
		lFunc.Debugf("Duration is not provided. Preserved current CA validity duration")
	}

	// A root CA signs its own reissue; a subordinate CA is signed by its parent.
	// signCertificate returns ErrCANotFound if the issuing CA does not exist.
	issuerCAID := input.CAID
	if ca.Certificate.SubjectKeyID != ca.Certificate.AuthorityKeyID {
		issuerCAID = ca.Certificate.IssuerCAMetadata.ID
	}
	lFunc.Debugf("reissuing CA %s signed by CA %s", input.CAID, issuerCAID)

	// Create a CSR with the existing key using the current certificate as template
	csr, err := chelpers.GenerateCertificateRequestFromCertificate(signer, currentCert)
	if err != nil {
		lFunc.Errorf("could not create CSR for reissued CA: %s", err)
		return nil, err
	}

	signedCert, err := svc.signCertificate(ctx, services.SignCertificateInput{
		CAID:            issuerCAID,
		CertRequest:     (*models.X509CertificateRequest)(csr),
		IssuanceProfile: profile,
	}, subjectKey, true)
	if err != nil {
		lFunc.Errorf("could not sign reissued CA certificate: %s", err)
		return nil, err
	}
	newCert := (*x509.Certificate)(signedCert.Certificate)

	// Get old serial number for linking metadata
	oldSerialNumber := ca.Certificate.SerialNumber

	// Update old certificate metadata to link to new certificate
	if ca.Certificate.Metadata == nil {
		ca.Certificate.Metadata = map[string]any{}
	}
	ca.Certificate.Metadata[models.CAMetadataReissuedAsKey] = helpers.SerialNumberToHexString(newCert.SerialNumber)
	ca.Certificate.Metadata[models.CAMetadataReissuedAtKey] = time.Now().Format(time.RFC3339)

	// Update the old certificate in storage
	_, err = svc.certStorage.Update(ctx, &ca.Certificate)
	if err != nil {
		lFunc.Errorf("could not update old certificate metadata: %s", err)
		return nil, err
	}

	// Create new certificate metadata with link to old certificate; it keeps the crypto marks signing set.
	newMetadata := maps.Clone(signedCert.Metadata)
	if newMetadata == nil {
		newMetadata = map[string]any{}
	}
	newMetadata[models.CAMetadataReissuedFromKey] = oldSerialNumber
	newMetadata[models.CAMetadataReissueReasonKey] = "certificate-reissuance"

	// Create the new certificate record
	newCertificateRecord := models.Certificate{
		SerialNumber:     helpers.SerialNumberToHexString(newCert.SerialNumber),
		SubjectKeyID:     signedCert.SubjectKeyID,
		AuthorityKeyID:   signedCert.AuthorityKeyID,
		Metadata:         newMetadata,
		Status:           models.StatusActive,
		Certificate:      (*models.X509Certificate)(newCert),
		Extensions:       certificateExtensionsFromX509(newCert),
		KeyMetadata:      ca.Certificate.KeyMetadata,
		Subject:          ca.Certificate.Subject,
		Issuer:           ca.Certificate.Issuer,
		ValidFrom:        newCert.NotBefore,
		ValidTo:          newCert.NotAfter,
		IssuerCAMetadata: ca.Certificate.IssuerCAMetadata,
		Type:             ca.Certificate.Type,
		EngineID:         subjectKey.EngineID,
		// A reissued certificate keeps the CA's key.
		KeyID: subjectKey.ID,
		IsCA:  true,
	}

	// Signing already inserted the new certificate; add its reissuance metadata.
	_, err = svc.certStorage.Update(ctx, &newCertificateRecord)
	if err != nil {
		lFunc.Errorf("could not update new certificate: %s", err)
		return nil, err
	}

	// Update the CA to point to the new certificate
	ca.CertificateSerialNumber = newCertificateRecord.SerialNumber
	ca.Certificate = newCertificateRecord // Update the Certificate field to point to new certificate
	// Keep the CA's own metadata; only add or refresh the reissuance keys.
	if ca.Metadata == nil {
		ca.Metadata = map[string]any{}
	}
	maps.Copy(ca.Metadata, newMetadata)

	updatedCA, err := svc.caStorage.Update(ctx, ca)
	if err != nil {
		lFunc.Errorf("could not update CA with new certificate: %s", err)
		return nil, err
	}

	lFunc.Debugf("successfully reissued CA %s. New serial number: %s", input.CAID, newCertificateRecord.SerialNumber)

	return updatedCA, nil
}

// Returned Error Codes:
//   - ErrCANotFound
//     The specified CA can not be found in the Database
//   - ErrValidateBadRequest
//     The required variables of the data structure are not valid.
//   - ErrCAStatus
//     Cannot delete a CA that is not expired or revoked.
//   - ErrCascadeDeleteNotAllowed
//     Cascade delete not allowed by configuration.
//   - ErrCAFinalCRLPending
//     The CRL settings of the CA still retain its key: its final CRL is not issued yet.
//   - ErrCAKeyHeldByCRLSettings
//     Another CA's CRL settings still retain this CA's key.
func (svc *CAServiceBackend) DeleteCA(ctx context.Context, input services.DeleteCAInput) error {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := caValidator.Struct(input)
	if err != nil {
		lFunc.Errorf("DeleteCA struct validation error: %s", err)
		return errs.ErrValidateBadRequest
	}

	ca, err := svc.getCACertificateIfExists(ctx, input.CAID)
	if err != nil {
		return err
	}

	// Before any change: once the cascade starts, a failure would leave revoked children behind a CA still in place.
	// The key serials are walked once, here: the check and the release cover the same certificates.
	keySerials, err := svc.checkCACanBeDeleted(ctx, ca, false, lFunc)
	if err != nil {
		lFunc.Errorf("CA %s cannot be deleted yet: %s", input.CAID, err)
		return err
	}

	if err := svc.handleCascadeOperations(ctx, ca, input.CascadeDelete, lFunc); err != nil {
		return err
	}

	// Delete the CA
	err = svc.caStorage.Delete(ctx, input.CAID)
	if err != nil {
		lFunc.Errorf("something went wrong while deleting the CA %s %s", input.CAID, err)
		return err
	}

	// Finally, delete the private key from the crypto engine
	svc.retireCAKey(ctx, ca, keySerials, lFunc)

	return nil
}

func (svc *CAServiceBackend) SignCertificate(ctx context.Context, input services.SignCertificateInput) (*models.Certificate, error) {
	return svc.signCertificate(ctx, input, nil, false)
}

// checkCACanSign reports why the CA key must not sign at now: the CA must be ACTIVE and inside its
// validity window. The dates are checked as well because the stored status can lag behind them
// until the expiration monitor runs.
func checkCACanSign(ca *models.CACertificate, now time.Time) error {
	if ca.Certificate.Status != models.StatusActive {
		return fmt.Errorf("status is %s", ca.Certificate.Status)
	}

	if now.Before(ca.Certificate.ValidFrom) {
		return fmt.Errorf("not valid before %s", ca.Certificate.ValidFrom.Format(time.RFC3339))
	}

	if now.After(ca.Certificate.ValidTo) {
		return fmt.Errorf("expired at %s", ca.Certificate.ValidTo.Format(time.RFC3339))
	}

	return nil
}

// signCertificate retains a subject key already resolved by CA creation/reissuance.
// allowCA permits a SignAsCA profile: only CA creation and reissue set it.
func (svc *CAServiceBackend) signCertificate(ctx context.Context, input services.SignCertificateInput, subjectKey *models.Key, allowCA bool) (*models.Certificate, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := caValidator.Struct(input)
	if err != nil {
		lFunc.Errorf("SignCertificateInput struct validation error: %s", err)
		return nil, errs.ErrCANotFound
	}

	// Reject an inline SignAsCA profile before any CA/engine work; profiles resolved
	// by ID or from the CA default are checked once resolved below.
	if input.IssuanceProfile != nil && input.IssuanceProfile.SignAsCA && !allowCA {
		lFunc.Errorf("rejected sign_as_ca=true profile for CA %s: CA certificates are only issued by CA creation or reissue", input.CAID)
		return nil, errs.ErrSignAsCANotAllowed
	}

	ca, err := svc.getCACertificateIfExists(ctx, input.CAID)
	if err != nil {
		return nil, err
	}

	if err := checkCACanSign(ca, time.Now()); err != nil {
		lFunc.Errorf("CA %s cannot sign: %s", ca.ID, err)
		return nil, errs.ErrCAStatus
	}

	engine := svc.newX509Engine(lFunc)

	caCert := (*x509.Certificate)(ca.Certificate.Certificate)
	csr := (*x509.CertificateRequest)(input.CertRequest)

	caCertSigner := NewCertificateSigner(ctx, &ca.Certificate, svc.kmsService)

	var profile *models.IssuanceProfile

	// Give preference to the embedded IssuanceProfile if it's present
	if input.IssuanceProfile != nil {
		profileCopy := *input.IssuanceProfile
		profile = &profileCopy
		svc.dropLegacyCryptoEnforcement(ctx, profile)
	} else if input.IssuanceProfileID != "" {
		profile, err = svc.service.GetIssuanceProfileByID(ctx, services.GetIssuanceProfileByIDInput{
			ProfileID: input.IssuanceProfileID,
		})
		if err != nil {
			lFunc.Errorf("could not get issuance profile %s: %s", input.IssuanceProfileID, err)
			return nil, err
		}
	} else {
		// Use the CA default profile
		profile, err = svc.service.GetIssuanceProfileByID(ctx, services.GetIssuanceProfileByIDInput{
			ProfileID: ca.ProfileID,
		})
		if err != nil {
			lFunc.Errorf("could not get default ca issuance profile %s: %s", ca.ProfileID, err)
			return nil, err
		}
	}

	if profile.SignAsCA && !allowCA {
		lFunc.Errorf("rejected sign_as_ca=true profile for CA %s: CA certificates are only issued by CA creation or reissue", input.CAID)
		return nil, errs.ErrSignAsCANotAllowed
	}

	lFunc.Debugf("sign certificate request with %s CA", input.CAID)
	x509Cert, err := engine.SignCertificateRequest(ctx, csr, caCert, ca.ID, caCertSigner, *profile)
	if err != nil {
		lFunc.Errorf("could not sign certificate request with %s CA", caCert.Subject.CommonName)
		return nil, err
	}

	ski, err := helpers.GetSubjectKeyID(ctx, lFunc, x509Cert)
	if err != nil {
		lFunc.Errorf("could not get Subject Key Identifier for certificate: %s: %s", x509Cert.Subject.CommonName, err)
		return nil, err
	}

	aki, err := helpers.GetSubjectKeyID(ctx, lFunc, caCert)
	if err != nil {
		lFunc.Errorf("could not get Authority Key Identifier for CA: %s: %s", caCert.Subject.CommonName, err)
		return nil, err
	}

	// Detect whether the subject key is managed in the KMS and, if so, make this certificate reference it.
	certType := models.CertificateTypeImportedWithoutKey
	engineID, keyID := "", ""
	if subjectKey == nil {
		subjectKey = discoverCertificateKey(ctx, lFunc, svc.kmsService, x509Cert.PublicKey, "")
	}
	if subjectKey != nil {
		certType = models.CertificateTypeManaged
		engineID, keyID = subjectKey.EngineID, subjectKey.ID
	}

	marks, err := svc.withCryptoMarks(ctx, nil, x509Cert.PublicKey)
	if err != nil {
		return nil, err
	}

	cert := models.Certificate{
		Metadata:    marks,
		Type:        certType,
		Certificate: (*models.X509Certificate)(x509Cert),
		Extensions:  certificateExtensionsFromX509(x509Cert),
		IssuerCAMetadata: models.IssuerCAMetadata{
			SN:    helpers.SerialNumberToHexString(caCert.SerialNumber),
			ID:    ca.ID,
			Level: ca.Level,
		},
		Status:              models.StatusActive,
		KeyMetadata:         helpers.KeyStrengthMetadataFromCertificate(x509Cert),
		Subject:             chelpers.PkixNameToSubject(x509Cert.Subject),
		Issuer:              chelpers.PkixNameToSubject(x509Cert.Issuer),
		SerialNumber:        helpers.SerialNumberToHexString(x509Cert.SerialNumber),
		ValidFrom:           x509Cert.NotBefore,
		ValidTo:             x509Cert.NotAfter,
		RevocationTimestamp: time.Time{},
		IsCA:                x509Cert.IsCA,
		SubjectKeyID:        ski,
		AuthorityKeyID:      aki,
		EngineID:            engineID,
		KeyID:               keyID,
	}

	lFunc.Debugf("insert Certificate %s in storage engine", cert.SerialNumber)
	return svc.certStorage.Insert(ctx, &cert)
}

func (svc *CAServiceBackend) ImportCertificate(ctx context.Context, input services.ImportCertificateInput) (*models.Certificate, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	x509Cert := (*x509.Certificate)(input.Certificate)
	status := models.StatusActive
	if input.Certificate.NotAfter.Before(time.Now()) {
		status = models.StatusExpired
	}

	skid, err := helpers.GetSubjectKeyID(ctx, lFunc, x509Cert)
	if err != nil {
		lFunc.Errorf("could not get Subject Key Identifier for certificate: %s: %s", x509Cert.Subject.CommonName, err)
		return nil, err
	}

	metadata, err := svc.withCryptoMarks(ctx, input.Metadata, x509Cert.PublicKey)
	if err != nil {
		return nil, err
	}

	newCert := models.Certificate{
		Metadata:            metadata,
		Type:                models.CertificateTypeImportedWithoutKey,
		Certificate:         (*models.X509Certificate)(input.Certificate),
		Extensions:          certificateExtensionsFromX509(x509Cert),
		Status:              status,
		KeyMetadata:         helpers.KeyStrengthMetadataFromCertificate(x509Cert),
		Subject:             chelpers.PkixNameToSubject(input.Certificate.Subject),
		Issuer:              chelpers.PkixNameToSubject(input.Certificate.Issuer),
		SerialNumber:        helpers.SerialNumberToHexString(input.Certificate.SerialNumber),
		ValidFrom:           input.Certificate.NotBefore,
		ValidTo:             input.Certificate.NotAfter,
		RevocationTimestamp: time.Time{},
		IsCA:                x509Cert.IsCA,
		SubjectKeyID:        skid,
	}

	var parentCA *models.CACertificate
	svc.caStorage.SelectByCommonName(ctx, input.Certificate.Issuer.CommonName, storage.StorageListRequest[models.CACertificate]{
		ExhaustiveRun: true,
		ApplyFunc: func(ca models.CACertificate) {
			err := helpers.ValidateCertificate((*x509.Certificate)(ca.Certificate.Certificate), (*x509.Certificate)(input.Certificate), false)
			if err == nil {
				parentCA = &ca
			}
		},
	})

	if parentCA != nil {
		newCert.IssuerCAMetadata = models.IssuerCAMetadata{
			SN:    parentCA.Certificate.SerialNumber,
			ID:    parentCA.ID,
			Level: parentCA.Level,
		}
		newCert.AuthorityKeyID = parentCA.Certificate.SubjectKeyID
	} else {
		newCert.IssuerCAMetadata = models.IssuerCAMetadata{
			SN:    "-",
			ID:    "-",
			Level: -1,
		}
	}

	cert, err := svc.certStorage.Insert(ctx, &newCert)
	if err != nil {
		lFunc.Errorf("could not insert certificate: %s", err)
		return nil, err
	}

	return cert, nil
}

// Returned Error Codes:
//   - ErrCertificateNotFound
//     The specified Certificate can not be found in the Database
//   - ErrValidateBadRequest
//     The required variables of the data structure are not valid.
func (svc *CAServiceBackend) GetCertificateBySerialNumber(ctx context.Context, input services.GetCertificatesBySerialNumberInput) (*models.Certificate, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := caValidator.Struct(input)
	if err != nil {
		lFunc.Errorf("GetCertificatesBySerialNumberInput struct validation error: %s", err)
		return nil, errs.ErrValidateBadRequest
	}

	lFunc.Debugf("checking if Certificate '%s' exists", input.SerialNumber)
	exists, cert, err := svc.certStorage.SelectExistsBySerialNumber(ctx, input.SerialNumber)
	if err != nil {
		lFunc.Errorf("something went wrong while checking if Certificate '%s' exists in storage engine: %s", input.SerialNumber, err)
		return nil, err
	}

	if !exists {
		lFunc.Errorf("certificate %s can not be found in storage engine", input.SerialNumber)
		return nil, errs.ErrCertificateNotFound
	}

	return cert, nil
}

func (svc *CAServiceBackend) GetCertificateKey(ctx context.Context, input services.GetCertificateKeyInput) (*models.CertificateKey, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := caValidator.Struct(input)
	if err != nil {
		lFunc.Errorf("GetCertificateKeyInput struct validation error: %s", err)
		return nil, errs.ErrValidateBadRequest
	}

	cert, err := svc.service.GetCertificateBySerialNumber(ctx, services.GetCertificatesBySerialNumberInput{SerialNumber: input.SerialNumber})
	if err != nil {
		return nil, err
	}

	if cert.EngineID == "" {
		lFunc.Infof("the KMS does not hold the key of certificate %s", input.SerialNumber)
		return nil, errs.ErrKeyNotFound
	}

	key, err := certificateKey(ctx, svc.kmsService, cert.Certificate.PublicKey, cert.EngineID, cert.KeyID)
	if err != nil {
		lFunc.Infof("could not find the key of certificate %s in crypto engine %s: %s", input.SerialNumber, cert.EngineID, err)
		return nil, err
	}

	return &models.CertificateKey{
		ID:        key.ID,
		Digest:    key.Digest,
		EngineID:  key.EngineID,
		PKCS11URI: key.PKCS11URI,
		Algorithm: key.Algorithm,
		Size:      key.Size,
		PublicKey: key.PublicKey,
	}, nil
}

func (svc *CAServiceBackend) GetCertificates(ctx context.Context, input services.GetCertificatesInput) (string, error) {
	return svc.certStorage.SelectAll(ctx, storage.StorageListRequest[models.Certificate]{
		ExhaustiveRun: input.ExhaustiveRun,
		ApplyFunc:     input.ApplyFunc,
		QueryParams:   input.QueryParameters,
		ExtraOpts:     nil,
	})
}

// Returned Error Codes:
//   - ErrCANotFound
//     The specified CA can not be found in the Database
//   - ErrValidateBadRequest
//     The required variables of the data structure are not valid.
func (svc *CAServiceBackend) GetCertificatesByCA(ctx context.Context, input services.GetCertificatesByCAInput) (string, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := caValidator.Struct(input)
	if err != nil {
		lFunc.Errorf("GetCertificatesByCAInput struct validation error: %s", err)
		return "", errs.ErrValidateBadRequest
	}

	lFunc.Debugf("checking if CA '%s' exists", input.CAID)
	exists, _, err := svc.caStorage.SelectExistsByID(ctx, input.CAID)
	if err != nil {
		lFunc.Errorf("something went wrong while checking if CA '%s' exists in storage engine: %s", input.CAID, err)
		return "", err
	}

	if !exists {
		lFunc.Errorf("CA %s can not be found in storage engine", input.CAID)
		return "", errs.ErrCANotFound
	}

	lFunc.Debugf("reading certificates by %s CA", input.CAID)
	return svc.certStorage.SelectByCA(ctx, input.CAID, storage.StorageListRequest[models.Certificate]{
		ExhaustiveRun: input.ExhaustiveRun,
		ApplyFunc:     input.ApplyFunc,
		QueryParams:   input.QueryParameters,
		ExtraOpts:     nil,
	})
}

func (svc *CAServiceBackend) GetCertificatesByExpirationDate(ctx context.Context, input services.GetCertificatesByExpirationDateInput) (string, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	lFunc.Debugf("reading certificates by expiration date. expiresafter: %s. expiresbefore: %s", input.ExpiresAfter, input.ExpiresBefore)
	return svc.certStorage.SelectByExpirationDate(ctx, input.ExpiresBefore, input.ExpiresAfter, storage.StorageListRequest[models.Certificate]{
		ExhaustiveRun: input.ExhaustiveRun,
		ApplyFunc:     input.ApplyFunc,
		QueryParams:   input.QueryParameters,
		ExtraOpts:     nil,
	})
}

func (svc *CAServiceBackend) GetCertificatesByCaAndStatus(ctx context.Context, input services.GetCertificatesByCaAndStatusInput) (string, error) {
	return svc.certStorage.SelectByCAIDAndStatus(ctx, input.CAID, input.Status, storage.StorageListRequest[models.Certificate]{
		ExhaustiveRun: input.ExhaustiveRun,
		ApplyFunc:     input.ApplyFunc,
		QueryParams:   input.QueryParameters,
		ExtraOpts:     nil,
	})
}

func (svc *CAServiceBackend) GetCertificatesByStatus(ctx context.Context, input services.GetCertificatesByStatusInput) (string, error) {
	return svc.certStorage.SelectByStatus(ctx, input.Status, storage.StorageListRequest[models.Certificate]{
		ExhaustiveRun: input.ExhaustiveRun,
		ApplyFunc:     input.ApplyFunc,
		QueryParams:   input.QueryParameters,
		ExtraOpts:     nil,
	})
}

// Returned Error Codes:
//   - ErrCertificateNotFound
//     The specified Certificate can not be found in the Database
//   - ErrCertificateStatusTransitionNotAllowed
//     The specified status is not valid for this certficate due to its initial status
//   - ErrValidateBadRequest
//     The required variables of the data structure are not valid.
func (svc *CAServiceBackend) UpdateCertificateStatus(ctx context.Context, input services.UpdateCertificateStatusInput) (*models.Certificate, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := caValidator.Struct(input)
	if err != nil {
		lFunc.Errorf("UpdateCertificateStatus struct validation error: %s", err)
		return nil, errs.ErrValidateBadRequest
	}

	lFunc.Debugf("checking if certificate '%s' exists", input.SerialNumber)
	cert, err := svc.service.GetCertificateBySerialNumber(ctx, services.GetCertificatesBySerialNumberInput{
		SerialNumber: input.SerialNumber,
	})
	if err != nil {
		lFunc.Errorf("something went wrong while checking if certificate '%s' exists in storage engine: %s", input.SerialNumber, err)
		return nil, err
	}

	if cert.Status == models.StatusExpired {
		lFunc.Errorf("cannot update an expired certificate")
		return nil, errs.ErrCertificateStatusTransitionNotAllowed
	}

	if cert.Status == models.StatusRevoked && cert.RevocationReason != ocsp.CertificateHold {
		lFunc.Errorf("cannot update a revoke certificate in %s status. Only a revoked certificate with reason '6 - CertificateHold' can be unrevoked", cert.RevocationReason.String())
		return nil, errs.ErrCertificateStatusTransitionNotAllowed
	}

	cert.Status = input.NewStatus

	if input.NewStatus == models.StatusRevoked {
		rrb, _ := input.RevocationReason.MarshalText()
		lFunc.Infof("certificate with SN %s issued by CA with ID %s and CN %s is being revoked with revocation reason %d - %s", input.SerialNumber, cert.IssuerCAMetadata.ID, cert.Certificate.Issuer.CommonName, input.RevocationReason, string(rrb))
		cert.RevocationReason = input.RevocationReason
		cert.RevocationTimestamp = time.Now()
	} else {
		//Make sure to reset revocation TS in case of reactivation
		cert.RevocationTimestamp = time.Time{}
	}
	setSuspendedByCascade(cert, input.SuspendedByCascadeOf)

	lFunc.Debugf("updating %s certificate status to %s", input.SerialNumber, input.NewStatus)
	return svc.certStorage.Update(ctx, cert)
}

// Returned Error Codes:
//   - ErrCertificateNotFound
//     The specified Certificate can not be found in the Database
//   - ErrValidateBadRequest
//     The required variables of the data structure are not valid.
func (svc *CAServiceBackend) UpdateCertificateMetadata(ctx context.Context, input services.UpdateCertificateMetadataInput) (*models.Certificate, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := caValidator.Struct(input)
	if err != nil {
		lFunc.Errorf("UpdateCertificateMetadataInput struct validation error: %s", err)
		return nil, errs.ErrValidateBadRequest
	}

	lFunc.Debugf("checking if certificate '%s' exists", input.SerialNumber)
	cert, err := svc.service.GetCertificateBySerialNumber(ctx, services.GetCertificatesBySerialNumberInput{
		SerialNumber: input.SerialNumber,
	})
	if err != nil {
		lFunc.Errorf("something went wrong while checking if certificate '%s' exists in storage engine: %s", input.SerialNumber, err)
		return nil, err
	}

	updatedMetadata, err := chelpers.ApplyPatches[map[string]any](cert.Metadata, input.Patches)
	if err != nil {
		lFunc.Errorf("failed to apply patches to metadata for Certificate '%s': %v", input.SerialNumber, err)
		return nil, err
	}

	cert.Metadata = *updatedMetadata

	lFunc.Debugf("updating %s certificate metadata", input.SerialNumber)
	return svc.certStorage.Update(ctx, cert)
}

// Returned Error Codes:
//   - ErrCertificateNotFound
//     The specified Certificate can not be found in the Database
//   - ErrValidateBadRequest
//     The required variables of the data structure are not valid.
//   - ErrCertificateIssuerCAExists
//     Cannot delete certificate because the issuer CA still exists in the system.
func (svc *CAServiceBackend) DeleteCertificate(ctx context.Context, input services.DeleteCertificateInput) error {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := caValidator.Struct(input)
	if err != nil {
		lFunc.Errorf("DeleteCertificateInput struct validation error: %s", err)
		return errs.ErrValidateBadRequest
	}

	lFunc.Debugf("checking if certificate '%s' exists", input.SerialNumber)
	cert, err := svc.service.GetCertificateBySerialNumber(ctx, services.GetCertificatesBySerialNumberInput{
		SerialNumber: input.SerialNumber,
	})
	if err != nil {
		lFunc.Errorf("something went wrong while checking if certificate '%s' exists in storage engine: %s", input.SerialNumber, err)
		return err
	}

	// Check if the issuer CA still exists in the system
	lFunc.Debugf("checking if issuer CA '%s' still exists for certificate '%s'", cert.IssuerCAMetadata.ID, input.SerialNumber)
	_, err = svc.getCACertificateIfExists(ctx, cert.IssuerCAMetadata.ID)
	if err == nil {
		// Issuer CA exists, reject deletion
		lFunc.Errorf("cannot delete certificate %s: issuer CA %s still exists in the system", input.SerialNumber, cert.IssuerCAMetadata.ID)
		return errs.ErrCertificateIssuerCAExists
	} else if err != errs.ErrCANotFound {
		// Some other error occurred while checking CA existence
		lFunc.Errorf("error while checking if issuer CA '%s' exists: %s", cert.IssuerCAMetadata.ID, err)
		return err
	}

	// Issuer CA does not exist, proceed with deletion
	lFunc.Debugf("issuer CA '%s' not found, proceeding with certificate deletion", cert.IssuerCAMetadata.ID)
	lFunc.Debugf("deleting certificate %s from storage engine", input.SerialNumber)
	err = svc.certStorage.Delete(ctx, input.SerialNumber)
	if err != nil {
		lFunc.Errorf("something went wrong while deleting certificate '%s' from storage engine: %s", input.SerialNumber, err)
		return err
	}

	return nil
}

func createCAValidation(sl validator.StructLevel) {
	ca := sl.Current().Interface().(services.CreateCAInput)
	if !helpers.ValidateValidity(ca.CAExpiration) {
		// lFunc.Errorf("CA Expiration time ref is incompatible with the selected variable")
		sl.ReportError(ca.CAExpiration, "CAExpiration", "CAExpiration", "InvalidCAExpiration", "")
	}
}

func (svc *CAServiceBackend) GetIssuanceProfiles(ctx context.Context, input services.GetIssuanceProfilesInput) (string, error) {
	return svc.issuanceProfilesStorage.SelectAll(ctx, storage.StorageListRequest[models.IssuanceProfile]{
		ExhaustiveRun: input.ExhaustiveRun,
		ApplyFunc:     input.ApplyFunc,
		QueryParams:   input.QueryParameters,
		ExtraOpts:     map[string]any{},
	})
}

func (svc *CAServiceBackend) GetIssuanceProfileByID(ctx context.Context, input services.GetIssuanceProfileByIDInput) (*models.IssuanceProfile, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	exists, profile, err := svc.issuanceProfilesStorage.SelectByID(ctx, input.ProfileID)
	if err != nil {
		return nil, err
	}

	if !exists {
		lFunc.Errorf("issuance profile '%s' does not exist", input.ProfileID)
		return nil, errs.ErrIssuanceProfileNotFound
	}

	return profile, nil
}

func (svc *CAServiceBackend) CreateIssuanceProfile(ctx context.Context, input services.CreateIssuanceProfileInput) (*models.IssuanceProfile, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)
	id := uuid.NewV7().String()
	input.Profile.ID = id
	lFunc.Infof("creating issuance profile '%s' with ID '%s'", input.Profile.Name, id)

	if input.Profile.ExtendedKeyUsages == nil {
		input.Profile.ExtendedKeyUsages = []models.X509ExtKeyUsage{}
	}
	if err := svc.checkIssuanceProfileCrypto(ctx, &input.Profile); err != nil {
		return nil, err
	}

	p, err := svc.issuanceProfilesStorage.Insert(ctx, &input.Profile)
	if err != nil {
		lFunc.Errorf("could not create issuance profile '%s': %s", input.Profile.Name, err)
		return nil, err
	}

	lFunc.Infof("issuance profile '%s' with ID '%s' created successfully", input.Profile.Name, id)
	return p, nil
}

func (svc *CAServiceBackend) UpdateIssuanceProfile(ctx context.Context, input services.UpdateIssuanceProfileInput) (*models.IssuanceProfile, error) {
	if err := svc.checkIssuanceProfileCrypto(ctx, &input.Profile); err != nil {
		return nil, err
	}
	return svc.issuanceProfilesStorage.Update(ctx, &input.Profile)
}

// checkIssuanceProfileCrypto drops (with a warning) the 3.8 crypto_enforcement block a client may still send, and
// refuses a crypto profile id the KMS does not know.
func (svc *CAServiceBackend) checkIssuanceProfileCrypto(ctx context.Context, profile *models.IssuanceProfile) error {
	svc.dropLegacyCryptoEnforcement(ctx, profile)
	if profile.CryptoProfileID == nil {
		return nil
	}
	if *profile.CryptoProfileID == "" {
		profile.CryptoProfileID = nil
		return nil
	}
	_, err := svc.kmsService.GetCryptoProfile(ctx, services.GetCryptoProfileInput{ID: *profile.CryptoProfileID})
	if errors.Is(err, errs.ErrCryptoProfileNotFound) {
		return fmt.Errorf("%w: %w", errs.ErrValidateBadRequest, err)
	}
	return err
}

// dropLegacyCryptoEnforcement removes the 3.8 crypto_enforcement block of an issuance profile, which crypto_profile_id
// replaces, and logs that it was ignored.
func (svc *CAServiceBackend) dropLegacyCryptoEnforcement(ctx context.Context, profile *models.IssuanceProfile) {
	if profile.DropLegacyCryptoEnforcement() {
		chelpers.ConfigureLogger(ctx, svc.logger).Warn("issuance profile: the crypto_enforcement block is ignored since v4; reference a crypto profile with crypto_profile_id instead")
	}
}

func (svc *CAServiceBackend) DeleteIssuanceProfile(ctx context.Context, input services.DeleteIssuanceProfileInput) error {
	return svc.issuanceProfilesStorage.Delete(ctx, input.ProfileID)
}

// Returned Error Codes:
//   - ErrCANotFound
//     The specified CA can not be found in the Database
//   - ErrCAStatus
//     The CA is not in an active state
//   - ErrInvalidKeySpec
//     Neither or both of (Type+Bits) and KeyIdentifier were specified
//   - ErrSignAsCANotAllowed
//     The selected issuance profile has sign_as_ca enabled
//   - ErrValidateBadRequest
//     The required variables of the data structure are not valid.
func (svc *CAServiceBackend) CreateCertificate(ctx context.Context, input services.CreateCertificateInput) (*models.Certificate, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	if err := caValidator.Struct(input); err != nil {
		return nil, errs.ErrValidateBadRequest
	}

	// Validate key spec: exactly one mode must be chosen.
	// generateMode requires BOTH Type and Bits; a partial spec (one set, other zero)
	// falls through to the "neither" branch and returns ErrInvalidKeySpec.
	generateMode := input.KeySpec.Type != models.KeyType(0) && input.KeySpec.Bits != 0
	reuseMode := input.KeySpec.KeyIdentifier != ""

	if generateMode && reuseMode {
		return nil, errs.ErrInvalidKeySpec
	}
	if !generateMode && !reuseMode {
		return nil, errs.ErrInvalidKeySpec
	}
	// A certificate needs a key pair (C4 D15): an AES key is refused before any key is created.
	if generateMode && input.KeySpec.Type == models.KeyTypeAES {
		lFunc.Errorf("a certificate needs a key pair, not an AES key")
		return nil, errs.ErrInvalidKeySpec // bare: the controller matches it by equality
	}

	// Resolve the signing CA
	ca, err := svc.getCACertificateIfExists(ctx, input.CAID)
	if err != nil {
		return nil, err
	}

	if ca.Certificate.Status != models.StatusActive {
		lFunc.Errorf("%s CA is not active", ca.ID)
		return nil, errs.ErrCAStatus
	}

	// Resolve issuance profile: inline > referenced > CA default
	var profile *models.IssuanceProfile
	if input.IssuanceProfile != nil {
		profileCopy := *input.IssuanceProfile
		profile = &profileCopy
		// For CreateCertificate, override the Honor* flags so this operation uses the provided KeyUsage and ExtKeyUsage fields.
		profile.HonorExtendedKeyUsages = false
		profile.HonorKeyUsage = false
	} else if input.IssuanceProfileID != "" {
		profile, err = svc.service.GetIssuanceProfileByID(ctx, services.GetIssuanceProfileByIDInput{
			ProfileID: input.IssuanceProfileID,
		})
		if err != nil {
			lFunc.Errorf("could not get issuance profile %s: %s", input.IssuanceProfileID, err)
			return nil, err
		}
	} else {
		// Fall back to the CA's default profile
		if ca.ProfileID == "" {
			lFunc.Errorf("no issuance profile specified and CA %s has no default profile", input.CAID)
			return nil, errs.ErrIssuanceProfileNotFound
		}
		profile, err = svc.service.GetIssuanceProfileByID(ctx, services.GetIssuanceProfileByIDInput{
			ProfileID: ca.ProfileID,
		})
		if err != nil {
			lFunc.Errorf("could not get CA default issuance profile %s: %s", ca.ProfileID, err)
			return nil, err
		}
	}

	// Get or create the key
	var key *models.Key
	if reuseMode {
		key, err = svc.kmsService.GetKey(ctx, services.GetKeyInput{
			Identifier: input.KeySpec.KeyIdentifier,
		})
		if err != nil {
			lFunc.Errorf("could not get key %s: %s", input.KeySpec.KeyIdentifier, err)
			if errors.Is(err, errs.ErrKeyNotFound) {
				return nil, errs.ErrKeyNotFound
			}
			return nil, err
		}
		if !key.HasPrivateKey {
			lFunc.Errorf("key %s has no private key (a %s), a certificate needs a key pair", key.ID, key.ObjectType)
			return nil, errs.ErrInvalidKeySpec
		}
	} else {
		// The KMS only applies the system policy; the issuance profile's crypto profile is checked here, before a key is generated.
		if err = svc.checkNewKeySpec(ctx, input.KeySpec.Type.String(), input.KeySpec.Bits, profile.CryptoProfileID); err != nil {
			lFunc.Errorf("key spec for cert %s refused: %s", input.Subject.CommonName, err)
			return nil, err
		}
		key, err = svc.kmsService.CreateKey(ctx, services.CreateKeyInput{
			Algorithm: input.KeySpec.Type.String(),
			Size:      input.KeySpec.Bits,
			EngineID:  input.KeySpec.EngineID,
			Name:      fmt.Sprintf("Key For Cert CN=%s", input.Subject.CommonName),
		})
		if err != nil {
			lFunc.Errorf("could not create key for cert %s: %s", input.Subject.CommonName, err)
			return nil, err
		}
	}

	signer := NewKMSCryptoSigner(ctx, *key, svc.kmsService)

	// Build CSR from Subject
	subject := chelpers.SubjectToPkixName(input.Subject)

	entropy := software.NewLamassuEntropy(ctx)
	csrDerBytes, err := x509.CreateCertificateRequest(entropy, &x509.CertificateRequest{
		Subject: subject,
	}, signer)
	if err != nil {
		lFunc.Errorf("could not create CSR for cert %s: %s", input.Subject.CommonName, err)
		return nil, err
	}

	csr, err := x509.ParseCertificateRequest(csrDerBytes)
	if err != nil {
		return nil, err
	}

	lFunc.Debugf("signing certificate for CN=%s with CA %s", input.Subject.CommonName, input.CAID)
	cert, err := svc.service.SignCertificate(ctx, services.SignCertificateInput{
		CAID:            input.CAID,
		CertRequest:     (*models.X509CertificateRequest)(csr),
		IssuanceProfile: profile,
	})
	if err != nil {
		return nil, err
	}

	if len(input.Metadata) > 0 {
		pb := chelpers.NewPatchBuilder()
		for k, v := range input.Metadata {
			pb.Add(chelpers.JSONPointerBuilder(k), v)
		}
		cert, err = svc.service.UpdateCertificateMetadata(ctx, services.UpdateCertificateMetadataInput{
			SerialNumber: cert.SerialNumber,
			Patches:      pb.Build(),
		})
		if err != nil {
			lFunc.Errorf("could not apply metadata to certificate %s: %s", cert.SerialNumber, err)
			return nil, err
		}
	}

	return cert, nil
}
