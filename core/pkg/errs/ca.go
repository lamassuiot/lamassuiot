package errs

import "errors"

var (
	ErrCryptoEngineNotFound error = errors.New("crypto engine not found")

	ErrCANotFound             error = errors.New("CA not found")
	ErrCAAlreadyExists        error = errors.New("CA already exists")
	ErrCAStatus               error = errors.New("CA Status inconsistent")
	ErrCAAlreadyRevoked       error = errors.New("CA already revoked")
	ErrCAOnHold               error = errors.New("CA is on hold")
	ErrCAExpired              error = errors.New("CA is expired")
	ErrCAIncompatibleHashFunc error = errors.New("incompatible hash function")
	ErrCAIncompatibleValidity error = errors.New("incompatible expiration time ref")
	ErrCAIssuanceExpiration   error = errors.New("issuance expiration greater than CA expiration")
	ErrCAType                 error = errors.New("CA type inconsistent")
	ErrCAValidCertAndPrivKey  error = errors.New("CA and the provided key don't match")
	ErrCANotCA                error = errors.New("certificate is not a CA: basicConstraints cA flag is not set")

	ErrValidateBadRequest error = errors.New("struct validation error")

	ErrCertificateNotFound                   error = errors.New("certificate not found")
	ErrCertificateAlreadyExists              error = errors.New("certificate already exists")
	ErrCertificateInUse                      error = errors.New("certificate is in use")
	ErrCertificateAlreadyRevoked             error = errors.New("certificate already revoked")
	ErrCertificateStatusTransitionNotAllowed error = errors.New("new status transition not allowed for certificate")
	ErrCertificateIssuerCAExists             error = errors.New("cannot delete certificate: issuer CA still exists")
	// ErrCAFinalCRLPending: the CA cannot be deleted until the VA issues its final CRL and stops retaining its key.
	ErrCAFinalCRLPending error = errors.New("final CRL of the CA not issued yet")
	// ErrCAKeyHeldByCRLSettings: the key of the CA signs the CRLs of another CA, whose ACTIVE CRL settings retain it.
	ErrCAKeyHeldByCRLSettings error = errors.New("the key of the CA signs the CRLs of another CA")

	ErrCascadeDeleteNotAllowed error = errors.New("cascade delete operations are not allowed by configuration")

	ErrIssuanceProfileNotFound error = errors.New("issuance profile not found")

	// ErrSignAsCANotAllowed: only CA creation and reissue may issue a CA certificate (sign_as_ca=true).
	ErrSignAsCANotAllowed error = errors.New("sign_as_ca=true is not allowed when signing a certificate: CA certificates are only issued by CA creation or reissue")

	//KMS
	ErrKeyNotFound error = errors.New("key not found")
	// A digest names a public key, which several engines can hold: it does not address a single key then.
	ErrKeyEngineRequired error = errors.New("the public key is held by several engines: identify the key by its id or pkcs11 URI")
	// An identifier shaped like an id, a digest or a pkcs11 URI is read as that and never as an alias, so such
	// an alias would never resolve to the key it was set on.
	ErrKeyAliasReservedFormat error = errors.New("alias must not look like a key id (UUID), a key digest (64 hexadecimal digits) or a pkcs11 URI")
	// Resources such as certificates are bound to the key, so deleting it would leave them unable to sign.
	ErrKeyInUse error = errors.New("key is in use")
	// The engine already holds a key with the same public key, under the name its row carries.
	ErrKeyAlreadyExists error = errors.New("key already exists")
	// Key names are unique (KMIP 2.1 §4.32).
	ErrKeyNameExists error = errors.New("a key with this name already exists")
	// An alias names a single key: another key already has it.
	ErrKeyAliasExists error = errors.New("another key already has this alias")
	// The alias names several keys (only possible with data from before aliases were unique).
	ErrKeyAliasAmbiguous error = errors.New("the alias names several keys: identify the key by its id or digest")
	// The key's lifecycle state does not allow the operation (KMIP Wrong Key Lifecycle State).
	ErrKeyWrongState error = errors.New("the key's state does not allow this operation")
	// The key's material is destroyed (KMIP Object Destroyed).
	ErrKeyDestroyed error = errors.New("the key is destroyed")
	// The key's usage mask does not allow this use (KMIP Incompatible Cryptographic Usage Mask).
	ErrKeyUsageNotAllowed error = errors.New("the key's usage mask does not allow this use")
	// The key's usage limits are exhausted (KMIP Usage Limit Exceeded).
	ErrKeyUsageLimitExceeded error = errors.New("the key's usage limit is exceeded")
	// Another request changed the key's state between reading and writing it.
	ErrKeyStateChanged error = errors.New("the key changed state concurrently: retry")
	// ErrBadCryptographicParameters: the parameters of an operation are invalid for the key or forbidden by policy.
	ErrBadCryptographicParameters error = errors.New("bad cryptographic parameters")
	// ErrFeatureNotSupported: a cryptographic mode the KMS or the key's engine does not offer.
	ErrFeatureNotSupported error = errors.New("the requested cryptographic feature is not supported")
	// ErrCryptographicFailure: a decryption that does not authenticate. Its text never says why.
	ErrCryptographicFailure error = errors.New("cryptographic failure")

	// CreateCertificate
	ErrInvalidKeySpec error = errors.New("invalid key spec: exactly one of (Type+Bits) or KeyIdentifier must be provided")
)
