package services

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-playground/validator/v10"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/helpers"
	webhookclient "github.com/lamassuiot/lamassuiot/v4/backend/pkg/helpers/webhook-client"
	"github.com/lamassuiot/lamassuiot/v4/core"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/entropy"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/revocation"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	external_clients "github.com/lamassuiot/lamassuiot/v4/sdk/external"
	"github.com/sirupsen/logrus"
	"golang.org/x/crypto/ocsp"
)

var dmsValidate = validator.New()

type DMSManagerMiddleware func(services.DMSManagerService) services.DMSManagerService

type DMSManagerServiceBackend struct {
	service          services.DMSManagerService
	downstreamCert   *x509.Certificate
	dmsStorage       storage.DMSRepo
	deviceManagerCli services.DeviceManagerService
	caClient         services.CAService
	logger           *logrus.Entry
	crlCache         *crlCache
}

type DMSManagerBuilder struct {
	Logger                *logrus.Entry
	DevManagerCli         services.DeviceManagerService
	CAClient              services.CAService
	DMSStorage            storage.DMSRepo
	DownstreamCertificate *x509.Certificate
	// CRLCacheMaxBytes bounds the estimated memory of the CRLs cached for client certificate revocation checks.
	// 0 uses the default of 256 MB.
	CRLCacheMaxBytes uint64
	// CRLCacheMaxTTL bounds how long a downloaded CRL is reused; a CRL is never kept past its nextUpdate. 0 uses the
	// default of 1 hour.
	CRLCacheMaxTTL time.Duration
}

func NewDMSManagerService(builder DMSManagerBuilder) services.DMSManagerService {
	svc := &DMSManagerServiceBackend{
		dmsStorage:       builder.DMSStorage,
		caClient:         builder.CAClient,
		deviceManagerCli: builder.DevManagerCli,
		downstreamCert:   builder.DownstreamCertificate,
		logger:           builder.Logger,
		crlCache:         newCRLCache(builder.CRLCacheMaxBytes, builder.CRLCacheMaxTTL),
	}

	svc.service = svc

	return svc
}

func (svc *DMSManagerServiceBackend) SetService(service services.DMSManagerService) {
	svc.service = service
}

func (svc DMSManagerServiceBackend) GetDMSStats(ctx context.Context, input services.GetDMSStatsInput) (*models.DMSStats, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	total, err := svc.dmsStorage.CountWithFilters(ctx, input.QueryParameters)
	if err != nil {
		lFunc.Errorf("could not count dmss: %s", err)
		return &models.DMSStats{
			TotalDMSs: -1,
		}, nil
	}

	return &models.DMSStats{
		TotalDMSs: total,
	}, nil
}

func (svc DMSManagerServiceBackend) CreateDMS(ctx context.Context, input services.CreateDMSInput) (*models.DMS, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := dmsValidate.Struct(input)
	if err != nil {
		lFunc.Errorf("struct validation error: %s", err)
		return nil, errs.ErrValidateBadRequest
	}
	if err := validateDMSWebhooks(input.Settings); err != nil {
		lFunc.Errorf("webhook validation error: %s", err)
		return nil, err
	}
	if err := svc.validateDMSIssuanceProfile(ctx, lFunc, input.Settings); err != nil {
		return nil, err
	}
	lFunc.Debugf("checking if DMS '%s' exists", input.ID)
	if exists, _, err := svc.dmsStorage.SelectExists(ctx, input.ID); err != nil {
		lFunc.Errorf("something went wrong while checking if DMS '%s' exists in storage engine: %s", input.ID, err)
		return nil, err
	} else if exists {
		lFunc.Errorf("DMS '%s' already exist in storage engine", input.ID)
		return nil, errs.ErrDMSAlreadyExists
	}

	dms := &models.DMS{
		ID:           input.ID,
		Name:         input.Name,
		Metadata:     input.Metadata,
		CreationDate: time.Now(),
		Settings:     input.Settings,
	}

	dms, err = svc.dmsStorage.Insert(ctx, dms)
	if err != nil {
		lFunc.Errorf("could not insert DMS '%s': %s", input.ID, err)
		return nil, err
	}
	lFunc.Debugf("DMS '%s' persisted into storage engine", dms.ID)

	return dms, nil
}

func (svc DMSManagerServiceBackend) UpdateDMS(ctx context.Context, input services.UpdateDMSInput) (*models.DMS, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := dmsValidate.Struct(input)
	if err != nil {
		lFunc.Errorf("struct validation error: %s", err)
		return nil, errs.ErrValidateBadRequest
	}
	if err := validateDMSWebhooks(*input.Settings); err != nil {
		lFunc.Errorf("webhook validation error: %s", err)
		return nil, err
	}
	if err := svc.validateDMSIssuanceProfile(ctx, lFunc, *input.Settings); err != nil {
		return nil, err
	}

	dms, err := svc.GetDMSByID(ctx, services.GetDMSByIDInput{ID: input.ID})
	if err != nil {
		return nil, err
	}

	// nil means "not provided": keep the stored metadata. An empty map clears it.
	if input.Metadata != nil {
		dms.Metadata = input.Metadata
	}
	dms.Name = input.Name
	dms.Settings = *input.Settings

	lFunc.Debugf("updating DMS %s", input.ID)
	return svc.dmsStorage.Update(ctx, dms)
}

func (svc DMSManagerServiceBackend) UpdateDMSMetadata(ctx context.Context, input services.UpdateDMSMetadataInput) (*models.DMS, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := deviceValidate.Struct(input)
	if err != nil {
		lFunc.Errorf("UpdateDMSMetadata struct validation error: %s", err)
		return nil, errs.ErrValidateBadRequest
	}

	lFunc.Debugf("checking if DMS '%s' exists", input.ID)
	exists, dms, err := svc.dmsStorage.SelectExists(ctx, input.ID)
	if err != nil {
		lFunc.Errorf("something went wrong while checking if DMS '%s' exists in storage engine: %s", input.ID, err)
		return nil, err
	}

	if !exists {
		lFunc.Errorf("DMS %s can not be found in storage engine", input.ID)
		return nil, errs.ErrDMSNotFound
	}

	updatedMetadata, err := chelpers.ApplyPatches[map[string]any](dms.Metadata, input.Patches)
	if err != nil {
		lFunc.Errorf("failed to apply patches to metadata for DMS '%s': %v", input.ID, err)
		return nil, err
	}

	dms.Metadata = *updatedMetadata

	lFunc.Debugf("updating %s DMS metadata", input.ID)
	return svc.dmsStorage.Update(ctx, dms)
}

func (svc DMSManagerServiceBackend) DeleteDMS(ctx context.Context, input services.DeleteDMSInput) error {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := dmsValidate.Struct(input)
	if err != nil {
		lFunc.Errorf("struct validation error: %s", err)
		return errs.ErrValidateBadRequest
	}

	id := input.ID
	lFunc.Debugf("checking if DMS '%s' exists", id)
	exists, _, err := svc.dmsStorage.SelectExists(ctx, id)
	if err != nil {
		lFunc.Errorf("something went wrong while checking if DMS '%s' exists in storage engine: %s", id, err)
		return err
	} else if !exists {
		lFunc.Errorf("DMS '%s' does not exist in storage engine", id)
		return errs.ErrDMSNotFound
	}

	err = svc.dmsStorage.Delete(ctx, id)
	if err != nil {
		lFunc.Errorf("something went wrong while deleting the DMS %s %s", id, err)
		return err
	}

	return nil
}

func (svc DMSManagerServiceBackend) GetDMSByID(ctx context.Context, input services.GetDMSByIDInput) (*models.DMS, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := dmsValidate.Struct(input)
	if err != nil {
		lFunc.Errorf("struct validation error: %s", err)
		return nil, errs.ErrValidateBadRequest
	}
	lFunc.Debugf("checking if DMS '%s' exists", input.ID)
	exists, dms, err := svc.dmsStorage.SelectExists(ctx, input.ID)
	if err != nil {
		lFunc.Errorf("something went wrong while checking if DMS '%s' exists in storage engine: %s", input.ID, err)
		return nil, err
	} else if !exists {
		lFunc.Errorf("DMS '%s' does not exist in storage engine", input.ID)
		return nil, errs.ErrDMSNotFound
	}

	lFunc.Debugf("read DMS %s", dms.ID)

	return dms, nil
}

func (svc DMSManagerServiceBackend) GetAll(ctx context.Context, input services.GetAllInput) (string, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	bookmark, err := svc.dmsStorage.SelectAll(ctx, input.ExhaustiveRun, input.ApplyFunc, input.QueryParameters, nil)
	if err != nil {
		lFunc.Errorf("something went wrong while reading all DMSs from storage engine: %s", err)
		return "", err
	}

	return bookmark, nil
}

func (svc DMSManagerServiceBackend) CACerts(ctx context.Context, aps string) ([]*x509.Certificate, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	cas := []*x509.Certificate{}
	lFunc.Debugf("checking if DMS '%s' exists", aps)
	exists, dms, err := svc.dmsStorage.SelectExists(ctx, aps)
	if err != nil {
		lFunc.Errorf("something went wrong while checking if DMS '%s' exists in storage engine: %s", aps, err)
		return nil, err
	} else if !exists {
		lFunc.Errorf("DMS '%s' does not exist in storage engine", aps)
		return nil, errs.ErrDMSNotFound
	}

	caDistribSettings := dms.Settings.CADistributionSettings

	if caDistribSettings.IncludeLamassuSystemCA {
		if svc.downstreamCert == nil {
			lFunc.Warnf("downstream certificate is nil. skipping")
		} else {
			cas = append(cas, svc.downstreamCert)
		}
	}

	reqCAs := []string{}
	reqCAs = append(reqCAs, dms.Settings.CADistributionSettings.ManagedCAs...)

	if caDistribSettings.IncludeEnrollmentCA {
		reqCAs = append(reqCAs, dms.Settings.EnrollmentSettings.EnrollmentCA)
	}

	for _, ca := range reqCAs {
		lFunc.Debugf("Reading CA %s Certificate", ca)
		caResponse, err := svc.caClient.GetCAByID(ctx, services.GetCAByIDInput{
			CAID: ca,
		})
		if err != nil {
			lFunc.Errorf("something went wrong while reading CA '%s' by ID: %s", ca, err)
			return nil, err
		}

		lFunc.Debugf("got CA %s\n%s", caResponse.ID, chelpers.CertificateToPEM((*x509.Certificate)(caResponse.Certificate.Certificate)))

		cas = append(cas, (*x509.Certificate)(caResponse.Certificate.Certificate))
	}

	return cas, nil
}

func getESTLogFormatter() logrus.Formatter {
	formatter := *chelpers.LogFormatter
	formatter.FieldsOrder = append(formatter.FieldsOrder, "func")
	formatter.FieldsOrder = append(formatter.FieldsOrder, "dms")
	formatter.FieldsOrder = append(formatter.FieldsOrder, "device-cn")
	formatter.FieldsOrder = append(formatter.FieldsOrder, "step")
	formatter.FieldsOrder = append(formatter.FieldsOrder, "auth-method")
	formatter.FieldsOrder = append(formatter.FieldsOrder, "auth-status")
	formatter.FieldsOrder = append(formatter.FieldsOrder, "auth-uri")

	return &formatter
}

// validateClientCertificateEnrollment validates the client certificate chain against the DMS's configured
// client certificate validation CAs and performs a revocation check. clientCerts must be non-empty.
func (svc DMSManagerServiceBackend) validateClientCertificateEnrollment(ctx context.Context, lFunc *logrus.Entry, estAuthOptions models.EnrollmentOptionsESTRFC7030, clientCerts []*x509.Certificate) (*logrus.Entry, error) {
	leafClientCert := clientCerts[0]
	mtlsOpts := estAuthOptions.AuthOptionsMTLS

	lFunc = lFunc.WithField("auth-status", "verifying")
	lFunc = lFunc.WithField("auth-uri", fmt.Sprintf("CN=%s, SN=%s, Issuer=%s", leafClientCert.Subject.CommonName, helpers.SerialNumberToHexString(leafClientCert.SerialNumber), leafClientCert.Issuer.CommonName))
	lFunc.Debugf("presented client certificate")

	if mtlsOpts.AllowExpired {
		lFunc.Warnf("enrollment with expired certificates is allowed by DMS")
	} else {
		lFunc.Debugf("enrollment with expired certificates is NOT allowed by DMS")
	}

	if mtlsOpts.ChainLevelValidation > 0 && len(clientCerts) > mtlsOpts.ChainLevelValidation {
		lFunc.Warnf("presented client certificate chain has more levels than allowed by DMS configuration. Chain levels: %d, Allowed levels: %d. Trimming certificate chain validation to %d levels", len(clientCerts), mtlsOpts.ChainLevelValidation, mtlsOpts.ChainLevelValidation)
		clientCerts = clientCerts[:mtlsOpts.ChainLevelValidation]
	}

	// The first validation CA that validates the chain is used. If it is revoked in Lamassu the request is rejected
	// below, without trying the remaining validation CAs.
	var validationCA *models.CACertificate
	var validationChain []*x509.Certificate
	for _, caID := range mtlsOpts.ValidationCAs {
		ca, err := svc.caClient.GetCAByID(ctx, services.GetCAByIDInput{CAID: caID})
		if err != nil {
			lFunc.Warnf("could not obtain lamassu CA '%s'. Skipping to next validation CA: %s", caID, err)
			continue
		}
		chain, err := helpers.ValidateCertificates((*x509.Certificate)(ca.Certificate.Certificate), clientCerts, !mtlsOpts.AllowExpired)
		if err != nil {
			lFunc.Debugf("invalid validation using CA [%s] with CommonName '%s', SerialNumber '%s'", ca.ID, ca.Certificate.Subject.CommonName, ca.Certificate.SerialNumber)
			continue
		}
		lFunc.Infof("certificate validated. Revocation check will be performed next")
		validationCA = ca
		validationChain = chain
		break
	}

	if validationCA == nil {
		lFunc.WithField("auth-status", "failed").Errorf("aborting enrollment. used certificate not authorized for this DMS")
		return lFunc, errs.ErrDMSEnrollInvalidCert
	}

	if err := checkValidationCANotRevoked(lFunc, validationCA, "enrollment"); err != nil {
		return lFunc, err
	}

	// Check every certificate of the verified chain against the certificate that signed it. The last one is the
	// validation CA, whose status was checked above. Only enrollment walks the chain: the bootstrap certificate
	// usually comes from a PKI Lamassu does not know, so every link up to the trusted CA is untrusted until checked.
	// Re-enrollment does not need it, see validateClientCertificateReenrollment.
	for i := 0; i < len(validationChain)-1; i++ {
		cert := validationChain[i]
		certID := fmt.Sprintf("CN=%q, SN=%s", cert.Subject.CommonName, helpers.SerialNumberToHexString(cert.SerialNumber))
		err := svc.verifyCertificateNotRevoked(ctx, lFunc, cert, validationChain[i+1], mtlsOpts.AllowUnverifiableRevocation, fmt.Sprintf("enrollment (certificate %s)", certID))
		if err != nil {
			if i > 0 {
				err = fmt.Errorf("intermediate CA certificate (%s): %w", certID, err)
			}
			return lFunc, err
		}
	}

	return lFunc, nil
}

// checkValidationCANotRevoked rejects a validation CA that is revoked in Lamassu. The validation CA is the trust
// anchor of the presented chain, so its stored status is the only revocation source consulted for it.
func checkValidationCANotRevoked(lFunc *logrus.Entry, validationCA *models.CACertificate, operation string) error {
	if validationCA.Certificate.Status == models.StatusRevoked {
		lFunc.WithField("auth-status", "failed").Errorf("aborting %s. validation CA %s is revoked", operation, validationCA.ID)
		return fmt.Errorf("validation CA %s is revoked", validationCA.ID)
	}
	return nil
}

// validateClientCertificateReenrollment validates the presented client certificate for re-enrollment.
// It checks that the certificate's CommonName matches the CSR subject, then checks against the
// enrollment CA first, then falls back to the re-enrollment validation CAs,
// and finally verifies expiry and revocation status.
//
// Unlike enrollment, only the client certificate is checked for revocation, not a chain: on re-enrollment the PKI
// already knows the certificate and the device it was issued to, and the certificate is validated directly against
// the CA, with no intermediates in between. The validation CA itself is still rejected if it is revoked in Lamassu.
func (svc DMSManagerServiceBackend) validateClientCertificateReenrollment(ctx context.Context, lFunc *logrus.Entry, enrollCAID string, enrollCA *models.CACertificate, reEnrollSettings models.ReEnrollmentSettings, clientCerts []*x509.Certificate, csrSubjectCN string) (*logrus.Entry, error) {
	leafCert := clientCerts[0]

	lFunc = lFunc.WithField("auth-status", "verifying")
	lFunc = lFunc.WithField("auth-uri", fmt.Sprintf("CN=%s, SN=%s, Issuer=%s", leafCert.Subject.CommonName, helpers.SerialNumberToHexString(leafCert.SerialNumber), leafCert.Issuer.CommonName))
	lFunc.Debugf("presented client certificate")

	if leafCert.Subject.CommonName != csrSubjectCN {
		lFunc.WithField("auth-status", "failed").Errorf("aborting reenrollment. certificate CommonName '%s' does not match CSR subject CommonName '%s'", leafCert.Subject.CommonName, csrSubjectCN)
		return lFunc, errs.ErrDMSEnrollInvalidCert
	}

	validationCA := svc.findReenrollmentValidationCA(ctx, lFunc, enrollCAID, enrollCA, reEnrollSettings, leafCert)
	if validationCA == nil {
		caAki := string(leafCert.AuthorityKeyId)
		lFunc.WithField("auth-status", "failed").Errorf("aborting reenrollment process. Unknown CA:\nCN: %s\nAKI:%s", leafCert.Issuer.CommonName, caAki)
		return lFunc, errs.ErrDMSEnrollInvalidCert
	}

	if err := checkReenrollmentExpiry(lFunc, leafCert, reEnrollSettings); err != nil {
		return lFunc, err
	}

	if err := checkValidationCANotRevoked(lFunc, validationCA, "reenrollment"); err != nil {
		return lFunc, err
	}

	lFunc.Infof("checking certificate revocation status")
	allowUnverifiable := reEnrollSettings.ReEnrollmentOptionsESTRFC7030.AuthOptionsMTLS.AllowUnverifiableRevocation
	if err := svc.verifyCertificateNotRevoked(ctx, lFunc, leafCert, (*x509.Certificate)(validationCA.Certificate.Certificate), allowUnverifiable, "reenrollment"); err != nil {
		return lFunc, err
	}

	return lFunc, nil
}

// verifyCertificateNotRevoked fails closed: it returns nil only when cert is known not to be revoked, or when
// there is no revocation source to consult at all and allowUnverifiable is set.
func (svc DMSManagerServiceBackend) verifyCertificateNotRevoked(ctx context.Context, lFunc *logrus.Entry, cert, issuer *x509.Certificate, allowUnverifiable bool, operation string) error {
	status, err := svc.checkCertificateRevocation(ctx, cert, issuer)
	if err != nil {
		lFunc.WithField("auth-status", "failed").Errorf("aborting %s. could not verify certificate revocation status: %s", operation, err)
		return fmt.Errorf("could not verify certificate revocation status: %w", err)
	}

	switch status {
	case revocationStatusGood:
		lFunc.Infof("certificate is not revoked")
		return nil
	case revocationStatusRevoked:
		lFunc.WithField("auth-status", "failed").Errorf("aborting %s. certificate is revoked", operation)
		return fmt.Errorf("certificate is revoked")
	case revocationStatusNoSource:
		if allowUnverifiable {
			lFunc.Warnf("certificate is not managed by Lamassu and has no OCSP/CRL endpoints. Accepting it because DMS allows unverifiable revocation status")
			return nil
		}
		lFunc.WithField("auth-status", "failed").Errorf("aborting %s. certificate is not managed by Lamassu and has no OCSP/CRL endpoints to check its revocation status", operation)
		return fmt.Errorf("certificate revocation status cannot be verified: certificate is not managed by Lamassu and has no OCSP/CRL endpoints")
	default:
		lFunc.WithField("auth-status", "failed").Errorf("aborting %s. unexpected revocation status %d", operation, status)
		return fmt.Errorf("could not verify certificate revocation status: unexpected revocation status %d", status)
	}
}

// findReenrollmentValidationCA tries the enrollment CA first, then each of the re-enrollment validation CAs.
// Returns the first matching CA, or nil if none validated the leaf. The CA's Lamassu status is not considered here:
// a revoked CA is still returned, and the caller rejects the request without trying the remaining CAs.
func (svc DMSManagerServiceBackend) findReenrollmentValidationCA(ctx context.Context, lFunc *logrus.Entry, enrollCAID string, enrollCA *models.CACertificate, reEnrollSettings models.ReEnrollmentSettings, leafCert *x509.Certificate) *models.CACertificate {
	enrollCACert := (*x509.Certificate)(enrollCA.Certificate.Certificate)

	lFunc.Debugf("validating client certificate using EST Enrollment CA which has ID=%s CN=%s SN=%s", enrollCAID, enrollCA.Certificate.Subject.CommonName, enrollCA.Certificate.SerialNumber)
	if err := helpers.ValidateCertificate(enrollCACert, leafCert, false); err == nil {
		lFunc.Infof("certificate validated. Revocation and Expiration (if needed) check will be performed next")
		return enrollCA
	}
	lFunc.Warnf("invalid validation using enroll CA. Will try validating using re-enrollment validation CAs")

	validationCAs := reEnrollSettings.ReEnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ValidationCAs
	aValCAsCtr := len(validationCAs)
	lFunc.Debugf("DMS has %d re-enrollment validation CAs", aValCAsCtr)

	for idx, caID := range validationCAs {
		lFunc.Debugf("[%d/%d] obtaining validation with ID %s", idx, aValCAsCtr, caID)
		ca, err := svc.caClient.GetCAByID(ctx, services.GetCAByIDInput{CAID: caID})
		if err != nil {
			lFunc.Warnf("[%d/%d] could not obtain lamassu CA with ID %s. Skipping to next validation CA: %s", idx, aValCAsCtr, caID, err)
			continue
		}
		caCert := (*x509.Certificate)(ca.Certificate.Certificate)
		if err = helpers.ValidateCertificate(caCert, leafCert, false); err != nil {
			lFunc.Debugf("[%d/%d] invalid validation using CA [%s] with CommonName '%s', SerialNumber '%s'", idx, aValCAsCtr, ca.ID, ca.Certificate.Subject.CommonName, ca.Certificate.SerialNumber)
			continue
		}
		lFunc.Debugf("[%d/%d] OK validation using CA [%s] with CommonName '%s', SerialNumber '%s'", idx, aValCAsCtr, ca.ID, ca.Certificate.Subject.CommonName, ca.Certificate.SerialNumber)
		return ca
	}

	return nil
}

// checkReenrollmentExpiry logs the expiry policy and returns an error if the certificate is
// expired and the DMS does not allow expired renewals.
func checkReenrollmentExpiry(lFunc *logrus.Entry, leafCert *x509.Certificate, reEnrollSettings models.ReEnrollmentSettings) error {
	if reEnrollSettings.EnableExpiredRenewal {
		lFunc.Warnf("DMS configured to allow reenrollment with expired certificates")
	} else {
		lFunc.Info("DMS configured to NOT allow reenrollment with expired certificates")
	}

	if time.Now().After(leafCert.NotAfter) {
		if reEnrollSettings.EnableExpiredRenewal {
			lFunc.Warnf("presented an expired certificate: %s", time.Since(leafCert.NotBefore))
			return nil
		}
		lFunc.WithField("auth-status", "failed").Errorf("aborting reenrollment. device has a valid but expired certificate")
		return fmt.Errorf("expired certificate")
	}

	return nil
}

// validateDMSWebhooks rejects external webhook configs that would fail on
// every enroll or reenroll, so the error surfaces when the DMS is configured.
func validateDMSWebhooks(settings models.DMSSettings) error {
	webhooks := []struct {
		operation string
		opts      models.EnrollmentOptionsESTRFC7030
	}{
		{"enrollment", settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030},
		{"reenrollment", settings.ReEnrollmentSettings.ReEnrollmentOptionsESTRFC7030},
	}
	for _, w := range webhooks {
		switch w.opts.AuthMode {
		case models.ESTAuthModeExternalWebhook, models.ESTAuthModeClientCertificateAndWebhook:
		default:
			continue
		}
		if err := webhookclient.ValidateWebhook(w.opts.AuthOptionsExternalWebhook); err != nil {
			return fmt.Errorf("%w: invalid %s external webhook config: %s", errs.ErrValidateBadRequest, w.operation, err)
		}
	}
	return nil
}

// invokeWebhook calls the configured external webhook and returns an error if the
// webhook denies the operation or cannot be reached (fail-closed).
// operation should be "enrollment" or "reenrollment" and is used in log messages and errors.
func invokeWebhook(ctx context.Context, lFunc *logrus.Entry, webhookConf models.WebhookCall, csr *x509.CertificateRequest, aps string, operation string) (*logrus.Entry, error) {
	lFunc = lFunc.WithField("auth-status", "verifying")
	lFunc.Infof("verifying %s using external webhook %s", operation, webhookConf.Name)

	webhookRequestBodyHeaders := make(map[string]string)
	requestURL := ""
	httpReq, ok := ctx.Value(core.LamassuContextKeyHTTPRequest).(*http.Request)
	if ok && httpReq != nil {
		for key, values := range httpReq.Header {
			if len(values) > 0 {
				webhookRequestBodyHeaders[key] = values[0]
			}
		}
		requestURL = httpReq.URL.String()
	}

	pemCsr := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr.Raw})
	b64EncodedCsr := base64.StdEncoding.EncodeToString(pemCsr)

	webhookRequestBody := map[string]any{
		"csr":       b64EncodedCsr,
		"aps":       aps,
		"device_cn": csr.Subject.CommonName,
		"http_request": map[string]any{
			"headers": webhookRequestBodyHeaders,
			"url":     requestURL,
		},
	}

	type webhookResponse struct {
		Authorized bool `json:"authorized"`
	}

	webhookTimeout := webhookclient.DefaultCallTimeout
	if webhookConf.Config.CallTimeout > 0 {
		webhookTimeout = time.Duration(webhookConf.Config.CallTimeout)
	}
	webhookCtx, cancel := context.WithTimeout(ctx, webhookTimeout)
	defer cancel()

	resp, err := webhookclient.InvokeJSONWebhook[webhookResponse](webhookCtx, lFunc, webhookConf, webhookRequestBody)
	if err != nil {
		if ctxErr := webhookCtx.Err(); ctxErr != nil {
			lFunc.WithField("auth-status", "failed").Errorf("aborting %s. external webhook authorization did not complete before deadline: %s", operation, ctxErr)
			return lFunc, fmt.Errorf("external webhook authorization timed out or was canceled: %w", ctxErr)
		}
		lFunc.WithField("auth-status", "failed").Errorf("aborting %s. got error while calling external webhook: %s", operation, err)
		// The EST controller returns this text to an unauthenticated device.
		return lFunc, errors.New("error while calling external webhook")
	}
	lFunc.Debugf("webhook response: %v", resp)
	if resp == nil {
		lFunc.WithField("auth-status", "failed").Errorf("aborting %s. external webhook didn't return a response", operation)
		return lFunc, fmt.Errorf("external webhook didn't return a response")
	}
	if !resp.Authorized {
		lFunc.WithField("auth-status", "failed").Errorf("aborting %s. external webhook denied %s", operation, operation)
		return lFunc, fmt.Errorf("external webhook denied %s", operation)
	}

	lFunc.Infof("webhook authorized %s", operation)
	return lFunc, nil
}

// clientCertValidator is a function type used by authenticateEST to delegate
// the per-operation (enroll / reenroll) certificate-chain validation logic.
type clientCertValidator func(ctx context.Context, lFunc *logrus.Entry, clientCerts []*x509.Certificate) (*logrus.Entry, error)

// authenticateEST runs the authentication step shared by Enroll and Reenroll,
// dispatching to the appropriate handler based on estAuthOptions.AuthMode.
// validateCert is called whenever the auth mode requires a client certificate;
// its implementation differs between enrollment and reenrollment.
func (svc DMSManagerServiceBackend) authenticateEST(
	ctx context.Context,
	lFunc *logrus.Entry,
	estAuthOptions models.EnrollmentOptionsESTRFC7030,
	csr *x509.CertificateRequest,
	aps string,
	operation string,
	validateCert clientCertValidator,
) (*logrus.Entry, error) {
	var err error
	switch estAuthOptions.AuthMode {
	case models.ESTAuthModeClientCertificate:
		lFunc = lFunc.WithField("auth-method", models.ESTAuthModeClientCertificate)
		var clientCerts []*x509.Certificate
		if singleCert, ok := ctx.Value(core.LamassuContextKeyAuthCredentialStruct).(*x509.Certificate); ok && singleCert != nil {
			clientCerts = []*x509.Certificate{singleCert}
		}
		if len(clientCerts) == 0 {
			lFunc.Errorf("aborting %s. No client certificate was presented", operation)
			return lFunc, errs.ErrDMSAuthModeNotSupported
		}
		lFunc, err = validateCert(ctx, lFunc, clientCerts)
		if err != nil {
			return lFunc, err
		}
		lFunc = lFunc.WithField("auth-status", "verified")
		lFunc.Infof("certificate verified")
		chelpers.AddAuthenticatedPrincipal(ctx, x509Principal(clientCerts[0]))

	case models.ESTAuthModeNoAuth:
		lFunc = lFunc.WithField("auth-method", models.ESTAuthModeNoAuth)
		lFunc = lFunc.WithField("auth-status", "verified")
		lFunc = lFunc.WithField("auth-uri", "NoAuth")
		lFunc.Warnf("DMS is configured with NoAuth, allowing %s", operation)
		chelpers.AddAuthenticatedPrincipal(ctx, "anonymous")

	case models.ESTAuthModeExternalWebhook:
		lFunc = lFunc.WithField("auth-method", models.ESTAuthModeExternalWebhook)
		lFunc, err = invokeWebhook(ctx, lFunc, estAuthOptions.AuthOptionsExternalWebhook, csr, aps, operation)
		if err != nil {
			return lFunc, err
		}
		lFunc = lFunc.WithField("auth-status", "verified")
		lFunc.Infof("external webhook authorized %s", operation)
		chelpers.AddAuthenticatedPrincipal(ctx, webhookPrincipal(estAuthOptions.AuthOptionsExternalWebhook))

	case models.ESTAuthModeClientCertificateAndWebhook:
		lFunc = lFunc.WithField("auth-method", models.ESTAuthModeClientCertificateAndWebhook)
		lFunc.Infof("combined auth: starting client certificate validation (step 1/2)")
		var clientCerts []*x509.Certificate
		if singleCert, ok := ctx.Value(core.LamassuContextKeyAuthCredentialStruct).(*x509.Certificate); ok && singleCert != nil {
			clientCerts = []*x509.Certificate{singleCert}
		}
		if len(clientCerts) == 0 {
			lFunc = lFunc.WithField("auth-status", "failed")
			lFunc.Errorf("aborting %s. No client certificate was presented", operation)
			return lFunc, errs.ErrDMSAuthModeNotSupported
		}
		lFunc, err = validateCert(ctx, lFunc, clientCerts)
		if err != nil {
			return lFunc, err
		}
		// The certificate authenticates the device even if the webhook then
		// denies the request: the device must not be recorded as unverified.
		chelpers.AddAuthenticatedPrincipal(ctx, x509Principal(clientCerts[0]))
		lFunc.Infof("combined auth: client certificate validation passed. Starting webhook validation (step 2/2)")
		lFunc, err = invokeWebhook(ctx, lFunc, estAuthOptions.AuthOptionsExternalWebhook, csr, aps, operation)
		if err != nil {
			return lFunc, err
		}
		lFunc = lFunc.WithField("auth-status", "verified")
		lFunc.Infof("combined auth: both client certificate and webhook validations passed")
		chelpers.AddAuthenticatedPrincipal(ctx, webhookPrincipal(estAuthOptions.AuthOptionsExternalWebhook))

	default:
		lFunc.Errorf("aborting %s. DMS is not correctly configured. No auth method configured. Specify an authentication method", operation)
		return lFunc, errs.ErrDMSAuthModeNotSupported
	}

	return lFunc, nil
}

// x509Principal identifies a validated EST client certificate for audit attribution.
func x509Principal(cert *x509.Certificate) string {
	return "x509:" + helpers.CertificateIdentity(cert)
}

// webhookPrincipal identifies the external webhook that authorized an EST
// request for audit attribution: by its name or, when it has none, by its host.
// Only the host is used, as the rest of the URL may carry credentials.
func webhookPrincipal(conf models.WebhookCall) string {
	if conf.Name != "" {
		return "webhook:" + conf.Name
	}
	if u, err := url.Parse(conf.Url); err == nil && u.Host != "" {
		return "webhook:" + u.Host
	}
	return "webhook:unnamed"
}

// Validation:
//   - Cert:
//     Only Bootstrap cert (CA issued By Lamassu)
func (svc DMSManagerServiceBackend) Enroll(ctx context.Context, csr *x509.CertificateRequest, aps string) (*x509.Certificate, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	lFunc.Logger.SetFormatter(getESTLogFormatter())

	lFunc = lFunc.WithField("func", "Enroll")
	lFunc = lFunc.WithField("dms", aps)
	lFunc = lFunc.WithField("device-cn", csr.Subject.CommonName)
	lFunc = lFunc.WithField("step", "PreEnroll")

	lFunc.Infof("starting enrollment process for device")

	lFunc.Debugf("checking if DMS '%s' exists", aps)
	dms, err := svc.service.GetDMSByID(ctx, services.GetDMSByIDInput{
		ID: aps,
	})
	if err != nil {
		lFunc.Errorf("aborting enrollment. Could not get DMS '%s': %s", aps, err)
		return nil, errs.ErrDMSNotFound
	}

	lFunc = lFunc.WithField("dms", dms.ID)
	enrollSettings := dms.Settings.EnrollmentSettings

	if enrollSettings.EnrollmentProtocol != models.EST {
		lFunc.Errorf("aborting enrollment. DMS doesn't support EST Protocol")
		return nil, errs.ErrDMSOnlyEST
	}

	estAuthOptions := enrollSettings.EnrollmentOptionsESTRFC7030

	lFunc = lFunc.WithField("step", "Authenticating")
	lFunc.Infof("starting authentication process")

	validateCert := func(ctx context.Context, lFunc *logrus.Entry, clientCerts []*x509.Certificate) (*logrus.Entry, error) {
		return svc.validateClientCertificateEnrollment(ctx, lFunc, estAuthOptions, clientCerts)
	}
	lFunc, err = svc.authenticateEST(ctx, lFunc, estAuthOptions, csr, aps, "enrollment", validateCert)
	if err != nil {
		return nil, err
	}

	lFunc.Infof("authentication process completed successfully")

	lFunc = lFunc.WithField("step", "CSRCheck")
	if enrollSettings.VerifyCSRSignature {
		err = checkCSRSignature(lFunc, csr, "enrollment")
		if err != nil {
			return nil, fmt.Errorf("invalid CSR signature")
		}
	} else {
		lFunc.Warn("DMS is configured with no CSR signature verification, allowing enrollment")
	}

	// Resolved before registering the device, so a rejected profile does not leave a device behind.
	issuanceProfile, err := svc.resolveIssuanceProfile(ctx, lFunc, dms, enrollSettings.EnrollmentCA)
	if err != nil {
		return nil, err
	}

	lFunc = lFunc.WithField("step", "DeviceReg")

	var device *models.Device
	// supersededSN is the certificate the device uses before this enrollment. It is revoked only once the new
	// certificate is bound to the device.
	supersededSN := ""
	device, err = svc.deviceManagerCli.GetDeviceByID(ctx, services.GetDeviceByIDInput{
		ID: csr.Subject.CommonName,
	})
	if err != nil {
		switch err {
		case errs.ErrDeviceNotFound:
			lFunc.Debugf("device '%s' doesn't exist", csr.Subject.CommonName)
		default:
			lFunc.Errorf("could not get device '%s': %s", csr.Subject.CommonName, err)
			return nil, err
		}
	} else {
		lFunc.Debugf("device '%s' does exist", csr.Subject.CommonName)
		if device.DMSOwner != dms.ID {
			lFunc.Errorf("aborting enrollment. device '%s' is registered with DMS '%s'", csr.Subject.CommonName, device.DMSOwner)
			return nil, errs.ErrDMSEnrollmentDenied
		}
		if device.Status == models.DeviceDecommissioned {
			lFunc.Errorf("aborting enrollment. device '%s' is decommissioned", device.ID)
			return nil, errs.ErrDeviceInvalidStatus
		}

		switch {
		case device.IdentitySlot == nil:
			// A registered device without identity is enrolling for the first time: there is nothing to replace.
			lFunc.Debugf("device '%s' has no identity yet. Continuing with its first enrollment", csr.Subject.CommonName)
		case enrollSettings.EnableReplaceableEnrollment:
			lFunc.Debugf("DMS allows new enrollments. Continuing enrollment for device '%s'", csr.Subject.CommonName)
			// The certificate the device uses now is revoked only once the new one is bound to the device.
			supersededSN = activeIdentitySerial(device)
		default:
			lFunc.Debugf("aborting enrollment. device '%s' already has an identity and the DMS forbids replacing it. enable enable_replaceable_enrollment in the DMS or renew with simplereenroll", csr.Subject.CommonName)
			return nil, errs.ErrDMSEnrollmentDenied
		}
	}

	// Check the previous identity before issuing its replacement. A stale
	// reference to a deleted certificate needs no superseding revocation.
	if supersededSN != "" {
		previous, err := svc.caClient.GetCertificateBySerialNumber(ctx, services.GetCertificatesBySerialNumberInput{SerialNumber: supersededSN})
		switch {
		case errors.Is(err, errs.ErrCertificateNotFound):
			supersededSN = ""
		case err != nil:
			return nil, err
		case !certificateBelongsToDevice(previous, device.ID):
			lFunc.Warnf("cannot replace certificate %q for device %q with unverified ownership", supersededSN, device.ID)
			return nil, errs.ErrDeviceInvalidStatus
		}
	}

	if enrollSettings.RegistrationMode == models.JITP {
		if device == nil {
			lFunc.Debugf("DMS is configured with JustInTime registration. will create device with ID %s", csr.Subject.CommonName)
			//contact device manager and register device first
			device, err = svc.deviceManagerCli.CreateDevice(ctx, services.CreateDeviceInput{
				ID:        csr.Subject.CommonName,
				Alias:     csr.Subject.CommonName,
				Tags:      enrollSettings.DeviceProvisionProfile.Tags,
				Metadata:  enrollSettings.DeviceProvisionProfile.Metadata,
				Icon:      enrollSettings.DeviceProvisionProfile.Icon,
				IconColor: enrollSettings.DeviceProvisionProfile.IconColor,
				DMSID:     dms.ID,
			})
			if err != nil {
				lFunc.Errorf("could not register device: %s", err)
				return nil, err
			}
		} else {
			lFunc.Debugf("skipping device registration since already exists")
		}
	} else if device == nil {
		lFunc.Errorf("aborting enrollment. DMS doesn't allow JustInTime registration. register the device manually or switch DMS JIT option ON")
		return nil, errs.ErrDMSEnrollmentDenied
	} else {
		lFunc.Infof("device %s already preregistered. continuing enrollment process", device.ID)
	}

	lFunc.Infof("device registration process completed successfully")

	lFunc = lFunc.WithField("step", "Signature")
	lFunc.Infof("starting signature process")

	lFunc.Infof("requesting certificate signature")
	crt, err := svc.caClient.SignCertificate(ctx, services.SignCertificateInput{
		CAID:            enrollSettings.EnrollmentCA,
		CertRequest:     (*models.X509CertificateRequest)(csr),
		IssuanceProfile: issuanceProfile,
	})
	if err != nil {
		lFunc.Errorf("could not issue certificate for device: %s", err)
		return nil, err
	}

	// The CA cannot take back a certificate it issued, so when it never gets bound to the device it is revoked.
	bound := false
	defer func() {
		if !bound {
			svc.revokeUnboundCertificate(ctx, lFunc, crt.SerialNumber, device.ID)
		}
	}()

	bindMode := models.DeviceEventTypeProvisioned
	if device.IdentitySlot == nil {
		bindMode = models.DeviceEventTypeProvisioned
	} else {
		bindMode = models.DeviceEventTypeReProvisioned
	}

	lFunc.Infof("assigning certificate to device")
	_, err = svc.service.BindIdentityToDevice(ctx, services.BindIdentityToDeviceInput{
		DeviceID:                device.ID,
		CertificateSerialNumber: crt.SerialNumber,
		BindMode:                bindMode,
	})
	if err != nil {
		lFunc.Errorf("could not assign certificate to device '%s': %s", csr.Subject.CommonName, err)
		return nil, err
	}
	bound = true

	lFunc.Infof("certificate signing process completed successfully")

	if supersededSN != "" {
		lFunc = lFunc.WithField("step", "PostEnroll")
		lFunc.Infof("starting PostEnroll process")
		_, err = svc.caClient.UpdateCertificateStatus(ctx, services.UpdateCertificateStatusInput{
			SerialNumber:     supersededSN,
			NewStatus:        models.StatusRevoked,
			RevocationReason: ocsp.Superseded,
		})
		if err != nil {
			lFunc.Warnf("could not revoke certificate %s: %s", supersededSN, err)
		} else {
			lFunc.Infof("revoked certificate %s successfully", supersededSN)
		}

		lFunc.Infof("PostEnroll process completed successfully")
	}

	lFunc = lFunc.WithField("step", "Done")
	lFunc.Infof("enrollment process completed successfully")

	return (*x509.Certificate)(crt.Certificate), nil
}

// certificateCleanupTimeout bounds the cleanup of a certificate that could not be bound, or that a renewal superseded.
// It runs after the request context may be gone, so it gets its own deadline instead of waiting on the CA indefinitely.
const certificateCleanupTimeout = 10 * time.Second

// revokeUnboundCertificate revokes a certificate that was issued but whose bind to the device failed, so it is not
// left valid with no owner. It never fails the enrollment: the caller already returns the bind error, and a problem
// here is only logged.
//
// A failed bind can still have stored the certificate in the device slot, and the Device Manager then marks the slot
// revoked when its certificate is. So the device is read again and the certificate is kept when the device holds it, or
// when that cannot be checked. It runs on a context that survives the cancellation of the request, which is often what
// made the bind fail.
func (svc DMSManagerServiceBackend) revokeUnboundCertificate(ctx context.Context, lFunc *logrus.Entry, serialNumber string, deviceID string) {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), certificateCleanupTimeout)
	defer cancel()

	device, err := svc.deviceManagerCli.GetDeviceByID(cleanupCtx, services.GetDeviceByIDInput{ID: deviceID})
	if err != nil {
		lFunc.Warnf("not revoking certificate %s after a failed bind: could not check whether device '%s' holds it: %s", serialNumber, deviceID, err)
		return
	}

	if device.IdentitySlot != nil && slices.Contains(slices.Collect(maps.Values(device.IdentitySlot.Secrets)), serialNumber) {
		lFunc.Warnf("not revoking certificate %s after a failed bind: device '%s' already holds it in its identity slot", serialNumber, deviceID)
		return
	}

	_, err = svc.caClient.UpdateCertificateStatus(cleanupCtx, services.UpdateCertificateStatusInput{
		SerialNumber:     serialNumber,
		NewStatus:        models.StatusRevoked,
		RevocationReason: ocsp.Unspecified,
	})
	if err != nil {
		lFunc.Warnf("could not revoke certificate %s after a failed bind to device '%s': %s", serialNumber, deviceID, err)
		return
	}

	lFunc.Infof("revoked certificate %s because it could not be bound to device '%s'", serialNumber, deviceID)
}

func (svc DMSManagerServiceBackend) Reenroll(ctx context.Context, csr *x509.CertificateRequest, aps string) (*x509.Certificate, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	lFunc.Logger.SetFormatter(getESTLogFormatter())

	lFunc = lFunc.WithField("func", "ReEnroll")
	lFunc = lFunc.WithField("dms", aps)
	lFunc = lFunc.WithField("device-cn", csr.Subject.CommonName)
	lFunc = lFunc.WithField("step", "PreReEnroll")

	lFunc.Infof("starting reenrollment process for device")

	if csr.Subject.CommonName == "" {
		lFunc.Errorf("aborting reenrollment. No CommonName in CSR")
		return nil, fmt.Errorf("no CommonName in CSR")
	}

	lFunc.Debugf("checking if DMS '%s' exists", aps)
	dms, err := svc.service.GetDMSByID(ctx, services.GetDMSByIDInput{
		ID: aps,
	})
	if err != nil {
		lFunc.Errorf("aborting reenrollment. Could not get DMS: %s", err)
		return nil, errs.ErrDMSNotFound
	}

	lFunc = lFunc.WithField("dms", dms.ID)
	enrollSettings := dms.Settings.EnrollmentSettings
	if enrollSettings.EnrollmentProtocol != models.EST {
		lFunc.Errorf("aborting reenrollment. DMS doesn't support EST Protocol")
		return nil, errs.ErrDMSOnlyEST
	}

	enrollCAID := enrollSettings.EnrollmentCA
	enrollCA, err := svc.caClient.GetCAByID(ctx, services.GetCAByIDInput{
		CAID: enrollCAID,
	})
	if err != nil {
		lFunc.Errorf("could not get enroll CA with ID=%s: %s", enrollCAID, err)
		return nil, err
	}

	reEnrollSettings := dms.Settings.ReEnrollmentSettings
	reEnrollAuthSettings := reEnrollSettings.ReEnrollmentOptionsESTRFC7030

	lFunc = lFunc.WithField("step", "Authenticating")
	lFunc.Infof("starting authentication process")

	validateCert := func(ctx context.Context, lFunc *logrus.Entry, clientCerts []*x509.Certificate) (*logrus.Entry, error) {
		return svc.validateClientCertificateReenrollment(ctx, lFunc, enrollCAID, enrollCA, reEnrollSettings, clientCerts, csr.Subject.CommonName)
	}
	lFunc, err = svc.authenticateEST(ctx, lFunc, reEnrollAuthSettings, csr, aps, "reenrollment", validateCert)
	if err != nil {
		return nil, err
	}

	lFunc.Infof("authentication process completed successfully")

	// Verify the request before looking up the device, as in Enroll.
	lFunc = lFunc.WithField("step", "CSRCheck")
	if enrollSettings.VerifyCSRSignature {
		err = checkCSRSignature(lFunc, csr, "reenrollment")
		if err != nil {
			return nil, fmt.Errorf("invalid CSR signature")
		}
	} else {
		lFunc.Warn("DMS is configured with no CSR signature verification, allowing reenrollment")
	}

	lFunc = lFunc.WithField("step", "DeviceCheck")
	var device *models.Device
	device, err = svc.deviceManagerCli.GetDeviceByID(ctx, services.GetDeviceByIDInput{
		ID: csr.Subject.CommonName,
	})
	if err != nil {
		switch err {
		case errs.ErrDeviceNotFound:
			lFunc.Debugf("device doesn't exist")
			return nil, err
		default:
			lFunc.Errorf("could not get device: %s", err)
			return nil, err
		}
	} else {
		lFunc.Debugf("device found")
	}
	if device.DMSOwner != dms.ID {
		lFunc.Warnf("cannot renew device %q registered with DMS %q", device.ID, device.DMSOwner)
		return nil, errs.ErrDMSEnrollmentDenied
	}
	if device.Status == models.DeviceDecommissioned {
		lFunc.Errorf("aborting reenrollment. device '%s' is decommissioned", device.ID)
		return nil, errs.ErrDeviceInvalidStatus
	}

	currentDeviceCertSN := activeIdentitySerial(device)
	if currentDeviceCertSN == "" {
		lFunc.Warnf("cannot renew device %q without a current identity", device.ID)
		return nil, errs.ErrDeviceInvalidStatus
	}
	currentDeviceCert, err := svc.caClient.GetCertificateBySerialNumber(ctx, services.GetCertificatesBySerialNumberInput{
		SerialNumber: currentDeviceCertSN,
	})
	if errors.Is(err, errs.ErrCertificateNotFound) {
		lFunc.Warnf("cannot renew device %q with missing certificate %q", device.ID, currentDeviceCertSN)
		return nil, errs.ErrDMSEnrollmentDenied
	}
	if err != nil {
		lFunc.Errorf("could not get device certificate '%s' from CA service: %s", currentDeviceCertSN, err)
		return nil, fmt.Errorf("could not get device certificate")
	}

	if !certificateBelongsToDevice(currentDeviceCert, device.ID) {
		lFunc.Warnf("cannot renew certificate %q for device %q with unverified ownership", currentDeviceCertSN, device.ID)
		return nil, errs.ErrDeviceInvalidStatus
	}

	lFunc.Debugf("device %s ActiveVersion=%d for IdentitySlot is certificate with SN=%s", device.ID, device.IdentitySlot.ActiveVersion, currentDeviceCert.SerialNumber)

	lFunc.Debugf("checking CSR has same RawSubject as the previous enrollment at byte level. DeviceID=%s ActiveVersion=%d", device.ID, device.IdentitySlot.ActiveVersion)
	//Compare CRT & CSR Subject bytes
	if slices.Compare(currentDeviceCert.Certificate.RawSubject, csr.RawSubject) != 0 {
		lFunc.Tracef("current device certificate raw subject (len=%d):\n%v", len(currentDeviceCert.Certificate.RawSubject), currentDeviceCert.Certificate.RawSubject)
		lFunc.Tracef("incoming csr raw subject (len=%d):\n%v", len(csr.RawSubject), csr.RawSubject)
		lFunc.Warnf("incoming CSR for device %s has different RawSubject compared with previous enrollment with ActiveVersion=%d. Will try shallow comparison", device.ID, device.IdentitySlot.ActiveVersion)

		type subjectComp struct {
			claim    string
			crtClaim string
			csrClaim string
		}

		crtSub := currentDeviceCert.Certificate.Subject
		csrSub := csr.Subject
		pairsToCompare := []subjectComp{
			{claim: "CommonName", crtClaim: crtSub.CommonName, csrClaim: csrSub.CommonName},
			{claim: "OrganizationalUnit", crtClaim: strings.Join(crtSub.OrganizationalUnit, ","), csrClaim: strings.Join(csrSub.OrganizationalUnit, ",")},
			{claim: "Organization", crtClaim: strings.Join(crtSub.Organization, ","), csrClaim: strings.Join(csrSub.Organization, ",")},
			{claim: "Locality", crtClaim: strings.Join(crtSub.Locality, ","), csrClaim: strings.Join(csrSub.Locality, ",")},
			{claim: "Province", crtClaim: strings.Join(crtSub.Province, ","), csrClaim: strings.Join(csrSub.Province, ",")},
			{claim: "Country", crtClaim: strings.Join(crtSub.Country, ","), csrClaim: strings.Join(csrSub.Country, ",")},
		}
		for _, pair2Comp := range pairsToCompare {
			if pair2Comp.crtClaim != pair2Comp.csrClaim {
				lFunc.Errorf("current device certificate and csr differ in claim %s. crt got '%s' while csr got '%s'", pair2Comp.claim, pair2Comp.crtClaim, pair2Comp.csrClaim)
				return nil, errs.ErrDMSEnrollmentDenied
			}
		}

	}

	now := time.Now()
	lFunc.Debugf("checking if DMS allows enrollment at current delta for device %s", device.ID)

	comparisonTimeThreshold := currentDeviceCert.Certificate.NotAfter.Add(-time.Duration(dms.Settings.ReEnrollmentSettings.ReEnrollmentDelta))
	lFunc.Debugf(
		"current device certificate expires at %s (%s duration). DMS allows reenrolling %s. Reenroll window opens %s. (delta=%s)",
		currentDeviceCert.Certificate.NotAfter.UTC().Format("2006-01-02T15:04:05Z07:00"),
		models.TimeDuration(currentDeviceCert.Certificate.NotAfter.Sub(now)).String(),
		reEnrollSettings.ReEnrollmentDelta.String(),
		comparisonTimeThreshold.UTC().Format("2006-01-02T15:04:05Z07:00"),
		models.TimeDuration(now.Sub(comparisonTimeThreshold)).String(),
	)

	//Check if current cert is REVOKED
	if currentDeviceCert.Status == models.StatusRevoked {
		lFunc.Errorf("aborting reenrollment as certificate %s is revoked with status code %s", currentDeviceCertSN, currentDeviceCert.RevocationReason)
		return nil, errs.ErrDMSEnrollmentDenied
	}

	//Check if Not in DMS ReEnroll Window
	if comparisonTimeThreshold.After(now) {
		lFunc.Errorf("aborting reenrollment. Device has a valid certificate but DMS reenrollment window does not allow reenrolling with %s delta. Update DMS or wait until the reenrollment window is open", models.TimeDuration(now.Sub(comparisonTimeThreshold)).String())
		return nil, errs.ErrDMSEnrollmentDenied
	}

	lFunc = lFunc.WithField("step", "Signature")
	lFunc.Infof("starting signature process")

	issuanceProfile, err := svc.resolveIssuanceProfile(ctx, lFunc, dms, enrollSettings.EnrollmentCA)
	if err != nil {
		return nil, err
	}

	lFunc.Infof("requesting certificate signature")
	crt, err := svc.caClient.SignCertificate(ctx, services.SignCertificateInput{
		CAID:            enrollSettings.EnrollmentCA,
		CertRequest:     (*models.X509CertificateRequest)(csr),
		IssuanceProfile: issuanceProfile,
	})
	if err != nil {
		lFunc.Errorf("could not issue certificate for device '%s': %s", csr.Subject.CommonName, err)
		return nil, err
	}

	// As in Enroll: a certificate that never gets bound to the device is revoked.
	bound := false
	defer func() {
		if !bound {
			svc.revokeUnboundCertificate(ctx, lFunc, crt.SerialNumber, device.ID)
		}
	}()

	lFunc.Infof("assigning certificate to device")
	_, err = svc.service.BindIdentityToDevice(ctx, services.BindIdentityToDeviceInput{
		DeviceID:                device.ID,
		CertificateSerialNumber: crt.SerialNumber,
		BindMode:                models.DeviceEventTypeRenewed,
	})
	if err != nil {
		lFunc.Errorf("could not assign certificate to device '%s': %s", csr.Subject.CommonName, err)
		return nil, err
	}
	bound = true

	// Retire the superseded certificate only now that the device has a new identity. The device must receive its new
	// certificate, so from here on failures are only logged. A client that disconnects must not prevent the revocation.
	retireCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), certificateCleanupTimeout)
	defer cancel()
	_, err = svc.caClient.UpdateCertificateMetadata(retireCtx, services.UpdateCertificateMetadataInput{
		SerialNumber: currentDeviceCertSN,
		Patches: chelpers.NewPatchBuilder().
			Remove(chelpers.JSONPointerBuilder(models.DMSAttachedToDeviceKey)).
			Remove(chelpers.JSONPointerBuilder(models.CAMetadataMonitoringExpirationDeltasKey)).
			Build(),
	})
	if err != nil {
		lFunc.Warnf("could not update superseded certificate metadata %s: %s", currentDeviceCertSN, err)
	}

	//revoke superseded cert if active. Don't try revoking expired or already revoked since is not a valid transition for the CA service.
	if currentDeviceCert.Status == models.StatusActive {
		if reEnrollSettings.RevokeOnReEnrollment {
			lFunc.Infof("revoking superseded certificate %s", currentDeviceCertSN)
			_, err = svc.caClient.UpdateCertificateStatus(retireCtx, services.UpdateCertificateStatusInput{
				SerialNumber:     currentDeviceCertSN,
				NewStatus:        models.StatusRevoked,
				RevocationReason: ocsp.Superseded,
			})
			if err != nil {
				lFunc.Warnf("could not revoke superseded certificate %s, it stays valid until it expires or is revoked: %s", currentDeviceCertSN, err)
			}
		} else {
			lFunc.Infof("DMS %s is configured to not revoke superseded certificate %s. Skipping revocation", dms.ID, currentDeviceCertSN)
		}
	}

	lFunc.Infof("certificate signing process completed successfully")

	lFunc = lFunc.WithField("step", "Done")
	lFunc.Infof("reenrollment process completed successfully")

	return (*x509.Certificate)(crt.Certificate), nil
}

func checkCSRSignature(lFunc *logrus.Entry, csr *x509.CertificateRequest, operation string) error {

	lFunc.Info("checking CSR signature")
	if err := csr.CheckSignature(); err != nil {
		lFunc.Errorf("aborting %s. Invalid CSR signature: %v", operation, err)
		return err
	}
	lFunc.Info("Valid CSR signature")

	return nil
}

func (svc DMSManagerServiceBackend) ServerKeyGen(ctx context.Context, csr *x509.CertificateRequest, aps string) (*x509.Certificate, any, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	var privKey any
	var err error

	dms, err := svc.GetDMSByID(ctx, services.GetDMSByIDInput{
		ID: aps,
	})
	if err != nil {
		return nil, nil, err
	}

	if !dms.Settings.ServerKeyGen.Enabled {
		lFunc.Errorf("server key generation not enabled for DMS: %s", aps)
		return nil, nil, fmt.Errorf("server key generation not enabled")
	}

	keyType := dms.Settings.ServerKeyGen.Key.Type
	keySize := dms.Settings.ServerKeyGen.Key.Bits

	//remove signature algorithm from csr
	csr.SignatureAlgorithm = x509.UnknownSignatureAlgorithm

	switch x509.PublicKeyAlgorithm(keyType) {
	case x509.RSA:
		rng := entropy.New(ctx)

		privKey, err = rsa.GenerateKey(rng, keySize)
		if err != nil {
			return nil, nil, err
		}
	case x509.ECDSA:
		var curve elliptic.Curve
		switch keySize {
		case 224:
			curve = elliptic.P224()
		case 256:
			curve = elliptic.P256()
		case 384:
			curve = elliptic.P384()
		case 521:
			curve = elliptic.P521()
		default:
			lFunc.Warnf("invalid key size of %d for ECDSA. Defaulting to 256 curve", keySize)
			curve = elliptic.P256()
		}

		rng := entropy.New(ctx)

		privKey, err = ecdsa.GenerateKey(curve, rng)
		if err != nil {
			lFunc.Errorf("could not generate ecdsa key: %s", err)
			return nil, nil, err
		}
	default:
		return nil, nil, fmt.Errorf("unsupported key type %s", keyType)
	}

	rng := entropy.New(ctx)

	newCsrBytes, err := x509.CreateCertificateRequest(rng, csr, privKey)
	if err != nil {
		lFunc.Errorf("could not generate new csr: %s", err)
		return nil, nil, err
	}

	newCsr, err := x509.ParseCertificateRequest(newCsrBytes)
	if err != nil {
		lFunc.Errorf("could not parse newly generated CSR: %s", err)
		return nil, nil, err
	}

	crt, err := svc.Enroll(ctx, newCsr, aps)
	if err != nil {
		lFunc.Errorf("could not enroll: %s", err)
		return nil, nil, err
	}

	return crt, privKey, nil
}

type revocationStatus int

const (
	revocationStatusGood revocationStatus = iota
	revocationStatusRevoked
	// revocationStatusNoSource means the certificate is not managed by Lamassu and carries no OCSP or CRL
	// endpoint, so there is nothing to check its revocation status against.
	revocationStatusNoSource
)

// checkCertificateRevocation determines the revocation status of cert, whose direct issuer is issuer.
// If the certificate is managed by Lamassu its stored status is used. Otherwise the OCSP servers and then the CRL
// distribution points listed in the certificate are consulted. An error is returned when the certificate lists
// revocation endpoints but none of them produced a valid, fresh and conclusive answer.
func (svc DMSManagerServiceBackend) checkCertificateRevocation(ctx context.Context, cert *x509.Certificate, issuer *x509.Certificate) (revocationStatus, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	clientSN := helpers.SerialNumberToHexString(cert.SerialNumber)
	lmsCrt, err := svc.caClient.GetCertificateBySerialNumber(ctx, services.GetCertificatesBySerialNumberInput{
		SerialNumber: clientSN,
	})
	if err != nil && err != errs.ErrCertificateNotFound {
		lFunc.Errorf("got unexpected error while searching certificate %s in Lamassu: %s", clientSN, err)
		return revocationStatusRevoked, err
	}

	if err == nil {
		// Serial numbers are only unique per issuer: make sure the stored certificate is the presented one.
		if lmsCrt.Certificate != nil && bytes.Equal(lmsCrt.Certificate.Raw, cert.Raw) {
			if lmsCrt.Status == models.StatusRevoked {
				lFunc.Errorf("client certificate %s is revoked", clientSN)
				return revocationStatusRevoked, nil
			}
			return revocationStatusGood, nil
		}
		lFunc.Warnf("certificate with serial number %s stored in Lamassu differs from the presented one. Checking revocation using the presented certificate's OCSP/CRL endpoints", clientSN)
	}

	if len(cert.OCSPServer) == 0 && len(cert.CRLDistributionPoints) == 0 {
		lFunc.Warnf("certificate %s is not managed by Lamassu and has no OCSP/CRL endpoints", clientSN)
		return revocationStatusNoSource, nil
	}

	now := time.Now()

	for _, ocspInstance := range cert.OCSPServer {
		ocspResp, err := external_clients.GetOCSPResponsePost(ocspInstance, cert, issuer, nil, true)
		if err != nil {
			lFunc.Warnf("could not get or validate ocsp response from server %s for certificate %s: %s. Checking with next revocation source", ocspInstance, clientSN, err)
			continue
		}

		if ocspResp.SerialNumber == nil || ocspResp.SerialNumber.Cmp(cert.SerialNumber) != 0 {
			lFunc.Warnf("ocsp response from server %s does not match certificate %s. Checking with next revocation source", ocspInstance, clientSN)
			continue
		}

		if ocspResp.Status == ocsp.Revoked {
			lFunc.Warnf("certificate was revoked at %s with %s revocation reason", ocspResp.RevokedAt.String(), models.RevocationReasonMap[ocspResp.RevocationReason])
			return revocationStatusRevoked, nil
		}

		if err := revocation.CheckFreshness(ocspResp.ThisUpdate, ocspResp.NextUpdate, now); err != nil {
			lFunc.Warnf("ocsp response from server %s for certificate %s is not fresh: %s. Checking with next revocation source", ocspInstance, clientSN, err)
			continue
		}

		if ocspResp.Status != ocsp.Good {
			lFunc.Warnf("ocsp server %s reports unknown status for certificate %s. Checking with next revocation source", ocspInstance, clientSN)
			continue
		}

		lFunc.Infof("ocsp server %s reports certificate %s as not revoked", ocspInstance, clientSN)
		return revocationStatusGood, nil
	}

	crlChecked := false
	for _, crlDP := range cert.CRLDistributionPoints {
		crl, cached, err := svc.crlCache.get(crlDP, issuer)
		if err != nil {
			lFunc.Warnf("could not get or validate crl from %s for certificate %s: %s. Checking with next revocation source", crlDP, clientSN, err)
			continue
		}
		lFunc.Debugf("crl from %s (cached: %t) thisUpdate=%s nextUpdate=%s", crlDP, cached, crl.ThisUpdate.UTC().Format(time.RFC3339), crl.NextUpdate.UTC().Format(time.RFC3339))

		idxClientCrt := slices.IndexFunc(crl.RevokedCertificateEntries, func(entry x509.RevocationListEntry) bool {
			return entry.SerialNumber != nil && entry.SerialNumber.Cmp(cert.SerialNumber) == 0
		})
		if idxClientCrt >= 0 {
			entry := crl.RevokedCertificateEntries[idxClientCrt]
			lFunc.Warnf("certificate was revoked at %s with %s revocation reason", entry.RevocationTime.String(), models.RevocationReasonMap[entry.ReasonCode])
			return revocationStatusRevoked, nil
		}

		if err := revocation.CheckFreshness(crl.ThisUpdate, crl.NextUpdate, now); err != nil {
			lFunc.Warnf("crl from %s is not fresh: %s. Checking with next revocation source", crlDP, err)
			continue
		}

		if err := revocation.CheckCRLScope(crl, cert, crlDP); err != nil {
			lFunc.Warnf("crl from %s does not cover certificate %s: %s. Checking with next revocation source", crlDP, clientSN, err)
			continue
		}

		lFunc.Infof("certificate not revoked. Client certificate %s not in CRL %s", clientSN, crlDP)
		crlChecked = true
		//don't return, check other CRLs
	}

	if crlChecked {
		return revocationStatusGood, nil
	}

	return revocationStatusRevoked, fmt.Errorf("none of the OCSP/CRL endpoints of certificate %s returned a valid, fresh and conclusive response", clientSN)
}

func (svc DMSManagerServiceBackend) BindIdentityToDevice(ctx context.Context, input services.BindIdentityToDeviceInput) (*models.BindIdentityToDeviceOutput, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	crt, err := svc.caClient.GetCertificateBySerialNumber(ctx, services.GetCertificatesBySerialNumberInput{
		SerialNumber: input.CertificateSerialNumber,
	})
	if err != nil {
		return nil, err
	}

	// The certificate must identify the target device. Reject mismatches before patching its metadata.
	if crt.Subject.CommonName != input.DeviceID || !certificateBelongsToDevice(crt, input.DeviceID) {
		lFunc.Errorf("cannot bind certificate %q to device %q because its identity or attachment does not match", input.CertificateSerialNumber, input.DeviceID)
		return nil, fmt.Errorf("%w: certificate '%s' does not belong to device '%s'", errs.ErrValidateBadRequest, input.CertificateSerialNumber, input.DeviceID)
	}

	device, err := svc.deviceManagerCli.GetDeviceByID(ctx, services.GetDeviceByIDInput{
		ID: input.DeviceID,
	})
	if err != nil {
		return nil, err
	}
	if device.Status == models.DeviceDecommissioned {
		lFunc.Errorf("cannot bind a certificate to decommissioned device '%s'", device.ID)
		return nil, errs.ErrDeviceInvalidStatus
	}

	dms, err := svc.GetDMSByID(ctx, services.GetDMSByIDInput{
		ID: device.DMSOwner,
	})
	if err != nil {
		return nil, err
	}

	expirationDeltas := models.CAMetadataMonitoringExpirationDeltas{
		{
			Delta:     dms.Settings.ReEnrollmentSettings.PreventiveReEnrollmentDelta,
			Name:      "Preventive",
			Triggered: false,
		},
		{
			Delta:     dms.Settings.ReEnrollmentSettings.CriticalReEnrollmentDelta,
			Name:      "Critical",
			Triggered: false,
		},
	}
	caAttachedToDevice := models.CAAttachedToDevice{
		AuthorizedBy: struct {
			RAID string "json:\"ra_id\""
		}{RAID: dms.ID},
		DeviceID: device.ID,
	}

	crt, err = svc.caClient.UpdateCertificateMetadata(ctx, services.UpdateCertificateMetadataInput{
		SerialNumber: crt.SerialNumber,
		Patches: chelpers.NewPatchBuilder().
			Add(chelpers.JSONPointerBuilder(models.CAMetadataMonitoringExpirationDeltasKey), expirationDeltas).
			Add(chelpers.JSONPointerBuilder(models.DMSAttachedToDeviceKey), caAttachedToDevice).
			Build(),
	})
	if err != nil {
		lFunc.Errorf("could not update certificate metadata with monitoring deltas for certificate with sn '%s': %s", crt.SerialNumber, err)
		return nil, err
	}

	idSlot := device.IdentitySlot
	eventType := models.DeviceEventTypeProvisioned
	eventDescription := ""
	if idSlot == nil {
		idSlot = &models.Slot[string]{
			Status:         models.SlotActive,
			ActiveVersion:  0,
			SecretType:     models.X509SlotProfileType,
			ExpirationDate: &crt.ValidTo,
			Secrets: map[int]string{
				0: crt.SerialNumber,
			},
			Events: map[time.Time]models.DeviceEvent{},
		}
	} else {
		idSlot.ActiveVersion = idSlot.ActiveVersion + 1
		idSlot.Status = models.SlotActive
		idSlot.ExpirationDate = &crt.ValidTo
		idSlot.Secrets[idSlot.ActiveVersion] = crt.SerialNumber
		eventType = input.BindMode
		eventDescription = fmt.Sprintf("New Active Version set to %d", idSlot.ActiveVersion)
	}
	updatedDevice, err := svc.deviceManagerCli.UpdateDeviceIdentitySlot(ctx, services.UpdateDeviceIdentitySlotInput{
		ID:   device.ID,
		Slot: *idSlot,
	})
	if err != nil {
		lFunc.Errorf("could not update device '%s' identity slot. Aborting enrollment process: %s", device.ID, err)
		return nil, err
	}
	// Device Manager can return success for an unchanged decommissioned device.
	if updatedDevice == nil || updatedDevice.Status == models.DeviceDecommissioned ||
		updatedDevice.IdentitySlot == nil || updatedDevice.IdentitySlot.Status != models.SlotActive ||
		updatedDevice.IdentitySlot.Secrets[updatedDevice.IdentitySlot.ActiveVersion] != crt.SerialNumber {
		return nil, fmt.Errorf("device %q did not activate certificate %q", device.ID, crt.SerialNumber)
	}

	_, err = svc.deviceManagerCli.CreateDeviceEvent(ctx, services.CreateDeviceEventInput{
		DeviceID:    device.ID,
		Timestamp:   time.Now(),
		Type:        eventType,
		Description: eventDescription,
		Source:      models.DMSManagerSource,
	})
	if err != nil {
		// The device already holds the certificate: failing here would hide a bind that did happen.
		lFunc.Warnf("could not create device event for device '%s': %s", device.ID, err)
	}

	return &models.BindIdentityToDeviceOutput{
		Certificate: crt,
		DMS:         dms,
		Device:      updatedDevice,
	}, nil
}

// resolveIssuanceProfile returns the issuance profile the DMS signs with: the one referenced by ID, the inline one, or
// the default profile of the enrollment CA. It fails with ErrDMSIssuanceProfileOverridesCN when that profile replaces
// the CSR CommonName, which is the device ID.
func (svc DMSManagerServiceBackend) resolveIssuanceProfile(ctx context.Context, lFunc *logrus.Entry, dms *models.DMS, enrollmentCA string) (*models.IssuanceProfile, error) {
	issuanceProfile := dms.Settings.IssuanceProfile
	if dms.Settings.IssuanceProfileID != "" {
		profile, err := svc.caClient.GetIssuanceProfileByID(ctx, services.GetIssuanceProfileByIDInput{
			ProfileID: dms.Settings.IssuanceProfileID,
		})
		if err != nil {
			lFunc.Errorf("could not get issuance profile with ID=%s: %s", dms.Settings.IssuanceProfileID, err)
			return nil, err
		}
		issuanceProfile = profile
	}

	if issuanceProfile == nil {
		lFunc.Warnf("no issuance profile configured for DMS. using default profile from CA")
		profile, err := svc.getProfileForCA(ctx, enrollmentCA)
		if err != nil {
			lFunc.Errorf("could not get default issuance profile from CA: %s", err)
			return nil, err
		}
		issuanceProfile = profile
	}

	if !issuanceProfile.HonorSubject && issuanceProfile.Subject.CommonName != "" {
		lFunc.Errorf("issuance profile '%s' replaces the device CommonName with '%s'", issuanceProfile.ID, issuanceProfile.Subject.CommonName)
		return nil, errs.ErrDMSIssuanceProfileOverridesCN
	}

	return issuanceProfile, nil
}

// validateDMSIssuanceProfile rejects DMS settings whose issuance profile replaces the certificate CommonName. The
// profile can change after the DMS is saved, so enrollment checks it again; a profile that cannot be resolved now is
// left to that check.
func (svc DMSManagerServiceBackend) validateDMSIssuanceProfile(ctx context.Context, lFunc *logrus.Entry, settings models.DMSSettings) error {
	_, err := svc.resolveIssuanceProfile(ctx, lFunc, &models.DMS{Settings: settings}, settings.EnrollmentSettings.EnrollmentCA)
	if errors.Is(err, errs.ErrDMSIssuanceProfileOverridesCN) {
		return fmt.Errorf("%w: %w", errs.ErrValidateBadRequest, err)
	}
	if err != nil {
		lFunc.Warnf("could not resolve the DMS issuance profile to validate it, enrollment will check it: %s", err)
	}
	return nil
}

func (svc DMSManagerServiceBackend) getProfileForCA(ctx context.Context, caID string) (*models.IssuanceProfile, error) {
	ca, err := svc.caClient.GetCAByID(ctx, services.GetCAByIDInput{
		CAID: caID,
	})
	if err != nil {
		return nil, err
	}

	profile, err := svc.caClient.GetIssuanceProfileByID(ctx, services.GetIssuanceProfileByIDInput{
		ProfileID: ca.ProfileID,
	})
	if err != nil {
		return nil, err
	}

	return profile, nil
}
