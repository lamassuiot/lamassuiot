package controllers

import (
	"fmt"

	"github.com/gin-gonic/gin"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
)

// maxRevocationMessage bounds the free text a revocation records.
const maxRevocationMessage = 255

func keyIdentifier(ctx *gin.Context) (string, bool) {
	type uriParams struct {
		ID string `uri:"id" binding:"required"`
	}
	var params uriParams
	if err := ctx.ShouldBindUri(&params); err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return "", false
	}
	return params.ID, true
}

// bindOptionalJSON binds a body that may be empty.
func bindOptionalJSON(ctx *gin.Context, v any) bool {
	if ctx.Request.ContentLength == 0 {
		return true
	}
	if err := ctx.ShouldBindJSON(v); err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return false
	}
	return true
}

func badRequest(ctx *gin.Context, format string, args ...any) {
	ctx.JSON(400, gin.H{"err": fmt.Errorf("%w: "+format, append([]any{errs.ErrValidateBadRequest}, args...)...).Error()})
}

func (r *kmsHttpRoutes) keyResponse(ctx *gin.Context, run func(services.KeyActionInput) (any, error)) {
	id, ok := keyIdentifier(ctx)
	if !ok {
		return
	}
	out, err := run(services.KeyActionInput{Identifier: id})
	if err != nil {
		r.handleError(ctx, err)
		return
	}
	ctx.JSON(200, out)
}

func (r *kmsHttpRoutes) ActivateKey(ctx *gin.Context) {
	r.keyResponse(ctx, func(in services.KeyActionInput) (any, error) { return r.svc.ActivateKey(ctx.Request.Context(), in) })
}

func (r *kmsHttpRoutes) DestroyKey(ctx *gin.Context) {
	r.keyResponse(ctx, func(in services.KeyActionInput) (any, error) { return r.svc.DestroyKey(ctx.Request.Context(), in) })
}

// DeactivateKey revokes the key for a non-compromise reason, CessationOfOperation by default: step one of removing it.
func (r *kmsHttpRoutes) DeactivateKey(ctx *gin.Context) {
	var body resources.DeactivateKeyBody
	if !bindOptionalJSON(ctx, &body) {
		return
	}
	reason := kmip.RevocationCessationOfOperation
	if body.Reason != "" {
		parsed, err := kmip.ParseRevocationReasonCode(body.Reason)
		if err != nil || parsed.IsCompromise() {
			badRequest(ctx, "reason must be a non-compromise revocation reason; use /revoke for a compromise")
			return
		}
		reason = parsed
	}
	if len(body.Message) > maxRevocationMessage {
		badRequest(ctx, "message longer than %d characters", maxRevocationMessage)
		return
	}
	r.keyResponse(ctx, func(in services.KeyActionInput) (any, error) {
		return r.svc.RevokeKey(ctx.Request.Context(), services.RevokeKeyInput{KeyActionInput: in, Reason: reason, Message: body.Message})
	})
}

// RevokeKey marks the key compromised: KeyCompromise or CACompromise only.
func (r *kmsHttpRoutes) RevokeKey(ctx *gin.Context) {
	var body resources.RevokeKeyBody
	if !bindOptionalJSON(ctx, &body) {
		return
	}
	reason, err := kmip.ParseRevocationReasonCode(body.Reason)
	if err != nil || !reason.IsCompromise() {
		badRequest(ctx, "reason must be KeyCompromise or CACompromise; use /deactivate for any other")
		return
	}
	if len(body.Message) > maxRevocationMessage {
		badRequest(ctx, "message longer than %d characters", maxRevocationMessage)
		return
	}
	r.keyResponse(ctx, func(in services.KeyActionInput) (any, error) {
		return r.svc.RevokeKey(ctx.Request.Context(), services.RevokeKeyInput{KeyActionInput: in, Reason: reason,
			Message: body.Message, CompromiseOccurrenceDate: body.CompromiseOccurrenceDate})
	})
}

// RestrictKey keeps only the listed usages of the key.
func (r *kmsHttpRoutes) RestrictKey(ctx *gin.Context) {
	var body resources.RestrictKeyBody
	if !bindOptionalJSON(ctx, &body) {
		return
	}
	keep, err := kmip.ParseUsageMask(body.Keep)
	if err != nil || keep == 0 {
		badRequest(ctx, "keep must list at least one known usage")
		return
	}
	r.keyResponse(ctx, func(in services.KeyActionInput) (any, error) {
		return r.svc.RestrictKey(ctx.Request.Context(), services.RestrictKeyInput{KeyActionInput: in, Keep: keep})
	})
}

// GetKeyAttributes returns the KMIP attributes of the key, all of them or those named by repeated ?name=.
func (r *kmsHttpRoutes) GetKeyAttributes(ctx *gin.Context) {
	names := ctx.QueryArray("name")
	r.keyResponse(ctx, func(in services.KeyActionInput) (any, error) {
		return r.svc.GetKeyAttributes(ctx.Request.Context(), services.GetKeyAttributesInput{KeyActionInput: in, Names: names})
	})
}

// signingUsage parses the purpose of a signature: Sign when empty.
func signingUsage(name string) (kmip.UsageMask, error) {
	if name == "" {
		return 0, nil
	}
	u, err := kmip.ParseUsageMask([]string{name})
	if err != nil || (u != kmip.UsageSign && u != kmip.UsageCertificateSign && u != kmip.UsageCRLSign) {
		return 0, fmt.Errorf("%w: usage must be Sign, CertificateSign or CRLSign", errs.ErrValidateBadRequest)
	}
	return u, nil
}
