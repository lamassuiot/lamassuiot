// Package cms reads and writes DER-encoded CMS messages (RFC 5652).
//
// ParseContentInfo reads the outer wrapper. Its Content holds the inner DER
// consumed by ParseSignedData, ParseEnvelopedData, VerifySignedData and
// DecryptEnvelopedData. BuildSignedData and BuildEnvelopedData return that
// same inner DER, so messages can also be nested without an extra wrapper.
//
// Parsing does not establish trust. The cryptographic helpers support one
// signer or recipient, SHA-256 with RSA or ECDSA, and AES-256-CBC with
// RSA-OAEP or static ECDH key management. CBC provides no authentication.
// Authenticate the plaintext before use and avoid exposing decryption errors
// to untrusted callers. VerifySignedData requires VerifyOptions.Roots to
// validate signer trust; skipping it needs an explicit InsecureSkipChainVerify.
package cms
