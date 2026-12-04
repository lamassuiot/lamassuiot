// Package conformance replays the OASIS KMIP 2.1 test vectors (Profiles 2.1 and Test Cases 2.1) against Lamassu and
// reports, per vector and per profile, what passes and why the rest does not.
//
// It is test-only code: the vectors carry symbolic values and the in-process target runs without authorization.
// No production package may import it (TestNoProductionImport).
package conformance
