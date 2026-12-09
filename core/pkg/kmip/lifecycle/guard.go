package lifecycle

import (
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
)

// Allow is the usage guard: it reports whether op may run on o at now. A Sign needs the Sign bit and a Signature Verify
// the Verify bit, whatever is signed: the KMS sees a digest, not a certificate or a CRL, so CertificateSign and CRLSign
// are attributes it keeps, not checks it makes (§4.17: they apply to Certify, which the KMS does not offer). Operations
// the guard does not know are refused.
func Allow(o Object, op kmip.Operation, now time.Time) error {
	switch op {
	case kmip.OpGetAttributes, kmip.OpGetAttributeList, kmip.OpCheck:
		return nil
	}
	s := Effective(o, now)
	if isDestroyed(s) {
		return ErrObjectDestroyed
	}
	switch op {
	case kmip.OpSign:
		if s != kmip.StateActive {
			return ErrWrongState
		}
		return requireMask(o, kmip.UsageSign)
	case kmip.OpSignatureVerify:
		if s != kmip.StateActive && s != kmip.StateDeactivated { // Deactivated keeps Verify, Compromised loses it
			return ErrWrongState
		}
		return requireMask(o, kmip.UsageVerify)
	case kmip.OpEncrypt:
		if s != kmip.StateActive {
			return ErrWrongState
		}
		return requireMask(o, kmip.UsageEncrypt)
	case kmip.OpDecrypt:
		if s != kmip.StateActive && s != kmip.StateDeactivated { // Deactivated keeps Decrypt, Compromised loses it
			return ErrWrongState
		}
		return requireMask(o, kmip.UsageDecrypt)
	}
	return ErrWrongState
}

func requireMask(o Object, want kmip.UsageMask) error {
	if !o.Mask.Has(want) {
		return ErrIncompatibleUsageMask
	}
	return nil
}

// Consume takes n units from o's usage limits. An object without usage limits is returned unchanged.
func Consume(o Object, n int64) (Object, error) {
	if o.Limits == nil {
		return o, nil
	}
	if o.Limits.Count < n {
		return o, ErrUsageLimitExceeded
	}
	out := o
	limits := *o.Limits
	limits.Count -= n
	out.Limits = &limits
	return out, nil
}

// CheckResult says which of the values a Check asked about are denied (§6.1.7).
type CheckResult struct {
	MaskDenied, CountDenied bool
}

// protectBits apply protection and need an Active object; processBits also work on a Deactivated one.
const (
	protectBits = kmip.UsageSign | kmip.UsageEncrypt | kmip.UsageCertificateSign | kmip.UsageCRLSign
	processBits = kmip.UsageVerify | kmip.UsageDecrypt
)

// Check answers a KMIP Check: whether o could be used now for every bit of mask, and for count units of its usage
// limits. A zero mask or a nil count is not checked.
func Check(o Object, mask kmip.UsageMask, count *int64, now time.Time) CheckResult {
	var r CheckResult
	if mask != 0 {
		s := Effective(o, now)
		switch {
		case !o.Mask.Has(mask):
			r.MaskDenied = true
		case mask&protectBits != 0 && s != kmip.StateActive:
			r.MaskDenied = true
		case mask&processBits != 0 && s != kmip.StateActive && s != kmip.StateDeactivated:
			r.MaskDenied = true
		}
	}
	if count != nil && o.Limits != nil && o.Limits.Count < *count {
		r.CountDenied = true
	}
	return r
}
