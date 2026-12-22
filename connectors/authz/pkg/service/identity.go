package service

import (
	"context"
	"fmt"
	"net/http"

	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/engine"
	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

// noMatchError is returned when auth material matches no active principals.
// It implements HTTPStatusCode() so the gin middleware maps it to 401.
type noMatchError struct{}

func (noMatchError) Error() string       { return "no matching principals found" }
func (noMatchError) HTTPStatusCode() int { return http.StatusUnauthorized }
func (noMatchError) Is(target error) bool {
	_, ok := target.(noMatchError)
	return ok
}

// ErrNoMatch is returned by IdentityResolver when auth material matches no active principals.
var ErrNoMatch error = noMatchError{}

type tenantAccessDeniedError struct{}

func (tenantAccessDeniedError) Error() string {
	return "principal is not associated with the requested tenant"
}
func (tenantAccessDeniedError) HTTPStatusCode() int { return http.StatusForbidden }
func (tenantAccessDeniedError) Is(target error) bool {
	_, ok := target.(tenantAccessDeniedError)
	return ok
}

// ErrTenantAccessDenied is returned when auth material matches active principal(s),
// but none of them is associated with the tenant_id in ctx.
var ErrTenantAccessDenied error = tenantAccessDeniedError{}

type tenantCheckUnavailableError struct{}

func (tenantCheckUnavailableError) Error() string {
	return "tenant access could not be verified"
}
func (tenantCheckUnavailableError) HTTPStatusCode() int { return http.StatusServiceUnavailable }
func (tenantCheckUnavailableError) Is(target error) bool {
	_, ok := target.(tenantCheckUnavailableError)
	return ok
}

var ErrTenantCheckUnavailable error = tenantCheckUnavailableError{}

// TenantPrincipalChecker verifies whether a principal is associated with a tenant.
type TenantPrincipalChecker interface {
	IsPrincipalInTenant(ctx context.Context, tenantID, principalID string) (bool, error)
}

// IdentityResolver is the single entry point for the "match auth material → load policies" flow.
type IdentityResolver struct {
	match         principalMatcher
	grants        engine.GrantStore
	policies      policyLoader
	tenantChecker TenantPrincipalChecker
}

// SetTenantPrincipalChecker configures optional tenant-to-principal filtering.
// When set and ctx carries LamassuContextKeyTenantID, only principals associated
// with that tenant have their policies loaded.
func (r *IdentityResolver) SetTenantPrincipalChecker(checker TenantPrincipalChecker) {
	r.tenantChecker = checker
}

func (r *IdentityResolver) filterPrincipalsByTenant(ctx context.Context, principalIDs []string) ([]string, error) {
	tenantID, ok := core.TenantIDFromContext(ctx)
	if !ok {
		return principalIDs, nil
	}
	if r.tenantChecker == nil {
		return nil, ErrTenantCheckUnavailable
	}

	filtered := make([]string, 0, len(principalIDs))
	for _, pid := range principalIDs {
		belongs, err := r.tenantChecker.IsPrincipalInTenant(ctx, tenantID, pid)
		if err != nil {
			return nil, fmt.Errorf("check tenant %s for principal %s: %w", tenantID, pid, err)
		}
		if belongs {
			filtered = append(filtered, pid)
		}
	}
	if len(filtered) == 0 {
		return nil, ErrTenantAccessDenied
	}
	return filtered, nil
}

// CheckPrincipalInTenant verifies that a single known principal belongs to the tenant
// in ctx (when a TenantPrincipalChecker is configured and ctx carries a tenant_id).
func (r *IdentityResolver) CheckPrincipalInTenant(ctx context.Context, principalID string) error {
	_, err := r.filterPrincipalsByTenant(ctx, []string{principalID})
	return err
}

// principalMatcher is the local interface for the MatchService.
type principalMatcher interface {
	MatchPrincipals(ctx context.Context, authMaterial any, authType string) ([]string, error)
}

type subjectMatcher interface {
	MatchSubjects(ctx context.Context, authMaterial any, authType string) ([]engine.ResolvedSubject, error)
}

// policyLoader is the local interface for PolicyManager used by IdentityResolver.
type policyLoader interface {
	GetPolicy(ctx context.Context, policyID string) (*models.Policy, error)
}

// NewIdentityResolver wires a MatchService, GrantStore, and PolicyManager into a resolver.
func NewIdentityResolver(match principalMatcher, grants engine.GrantStore, policies policyLoader) *IdentityResolver {
	return &IdentityResolver{match: match, grants: grants, policies: policies}
}

// loadGrantedPolicies fetches each policy referenced by grants and registers it in registry.
func (r *IdentityResolver) loadGrantedPolicies(ctx context.Context, registry *engine.PolicyRegistry, grants []models.PrincipalPolicy) error {
	ctx, span := otel.Tracer(models.OtelTracerName).Start(ctx, "authz.policy.load",
		trace.WithAttributes(attribute.Int("authz.grant_count", len(grants))),
	)
	loaded := 0
	defer func() {
		span.SetAttributes(attribute.Int("authz.policy_loaded_count", loaded))
		span.End()
	}()
	for _, g := range grants {
		policy, err := r.policies.GetPolicy(ctx, g.PolicyID)
		if err != nil {
			span.RecordError(err)
			span.SetStatus(codes.Error, err.Error())
			return fmt.Errorf("load policy %s: %w", g.PolicyID, err)
		}
		if err := registry.AddPolicy(policy); err != nil {
			span.RecordError(err)
			span.SetStatus(codes.Error, err.Error())
			return fmt.Errorf("register policy %s: %w", g.PolicyID, err)
		}
		loaded++
	}
	return nil
}

// Resolve matches auth material to active principals, loads all their granted policies,
// and returns a populated PolicyRegistry ready for Engine.Authorize or Engine.GetListFilter.
// Returns ErrNoMatch (check with errors.Is) when no principals matched.
func (r *IdentityResolver) Resolve(ctx context.Context, authMaterial any, authType string) (*engine.PolicyRegistry, []string, error) {
	matchCtx, matchSpan := otel.Tracer(models.OtelTracerName).Start(ctx, "authz.principal.match",
		trace.WithAttributes(attribute.String("authz.auth_type", authType)),
	)
	principalIDs, err := r.match.MatchPrincipals(matchCtx, authMaterial, authType)
	matchSpan.SetAttributes(attribute.Int("authz.matched_count", len(principalIDs)))
	if err != nil {
		matchSpan.RecordError(err)
		matchSpan.SetStatus(codes.Error, err.Error())
		matchSpan.End()
		return nil, nil, fmt.Errorf("match principals: %w", err)
	}
	matchSpan.End()

	if len(principalIDs) == 0 {
		return nil, nil, ErrNoMatch
	}

	principalIDs, err = r.filterPrincipalsByTenant(ctx, principalIDs)
	if err != nil {
		return nil, nil, err
	}

	registry := engine.NewPolicyRegistry()
	for _, pid := range principalIDs {
		grants, _, err := r.grants.ListForPrincipal(ctx, pid, nil)
		if err != nil {
			return nil, nil, fmt.Errorf("get policies for principal %s: %w", pid, err)
		}
		if err := r.loadGrantedPolicies(ctx, registry, grants); err != nil {
			return nil, nil, err
		}
	}
	return registry, principalIDs, nil
}

// ResolveSubjects matches auth material to active subjects and loads policies
// separately for each subject. This is used by HTTP authorization so policy
// grants cannot be merged across subjects before route constraints are checked.
func (r *IdentityResolver) ResolveSubjects(ctx context.Context, authMaterial any, authType string) ([]engine.SubjectPolicySet, []string, error) {
	var subjects []engine.ResolvedSubject
	if matcher, ok := r.match.(subjectMatcher); ok {
		matchCtx, matchSpan := otel.Tracer(models.OtelTracerName).Start(ctx, "authz.principal.match",
			trace.WithAttributes(
				attribute.String("authz.auth_type", authType),
				attribute.String("authz.match_mode", "subject"),
			),
		)
		matchedSubjects, err := matcher.MatchSubjects(matchCtx, authMaterial, authType)
		matchSpan.SetAttributes(attribute.Int("authz.matched_count", len(matchedSubjects)))
		if err != nil {
			matchSpan.RecordError(err)
			matchSpan.SetStatus(codes.Error, err.Error())
			matchSpan.End()
			return nil, nil, fmt.Errorf("match subjects: %w", err)
		}
		matchSpan.End()
		subjects = matchedSubjects
	} else {
		matchCtx, matchSpan := otel.Tracer(models.OtelTracerName).Start(ctx, "authz.principal.match",
			trace.WithAttributes(
				attribute.String("authz.auth_type", authType),
				attribute.String("authz.match_mode", "principal"),
			),
		)
		principalIDs, err := r.match.MatchPrincipals(matchCtx, authMaterial, authType)
		matchSpan.SetAttributes(attribute.Int("authz.matched_count", len(principalIDs)))
		if err != nil {
			matchSpan.RecordError(err)
			matchSpan.SetStatus(codes.Error, err.Error())
			matchSpan.End()
			return nil, nil, fmt.Errorf("match principals: %w", err)
		}
		matchSpan.End()
		subjects = make([]engine.ResolvedSubject, 0, len(principalIDs))
		for _, principalID := range principalIDs {
			subjects = append(subjects, engine.ResolvedSubject{
				PrincipalID: principalID,
				Attributes:  map[string]string{},
			})
		}
	}

	if len(subjects) == 0 {
		return nil, nil, ErrNoMatch
	}

	if _, ok := core.TenantIDFromContext(ctx); ok && r.tenantChecker == nil {
		return nil, nil, ErrTenantCheckUnavailable
	}

	if r.tenantChecker != nil {
		if tenantID, ok := core.TenantIDFromContext(ctx); ok {
			filteredSubjects := make([]engine.ResolvedSubject, 0, len(subjects))
			for _, subject := range subjects {
				belongs, err := r.tenantChecker.IsPrincipalInTenant(ctx, tenantID, subject.PrincipalID)
				if err != nil {
					return nil, nil, fmt.Errorf("check tenant %s for principal %s: %w", tenantID, subject.PrincipalID, err)
				}
				if belongs {
					filteredSubjects = append(filteredSubjects, subject)
				}
			}
			if len(filteredSubjects) == 0 {
				return nil, nil, ErrTenantAccessDenied
			}
			subjects = filteredSubjects
		}
	}

	subjectPolicies := make([]engine.SubjectPolicySet, 0, len(subjects))
	principalIDs := make([]string, 0, len(subjects))
	for _, subject := range subjects {
		if subject.Attributes == nil {
			subject.Attributes = map[string]string{}
		}
		registry := engine.NewPolicyRegistry()
		grants, _, err := r.grants.ListForPrincipal(ctx, subject.PrincipalID, nil)
		if err != nil {
			return nil, nil, fmt.Errorf("get policies for principal %s: %w", subject.PrincipalID, err)
		}
		if err := r.loadGrantedPolicies(ctx, registry, grants); err != nil {
			return nil, nil, err
		}
		subjectPolicies = append(subjectPolicies, engine.SubjectPolicySet{
			Subject:  subject,
			Policies: registry,
		})
		principalIDs = append(principalIDs, subject.PrincipalID)
	}
	return subjectPolicies, principalIDs, nil
}

// GetPoliciesForPrincipal loads policies for a single known principal ID and returns
// a populated PolicyRegistry. Used by the by-ID authorization path.
func (r *IdentityResolver) GetPoliciesForPrincipal(ctx context.Context, principalID string) (reg *engine.PolicyRegistry, err error) {
	ctx, span := otel.Tracer(models.OtelTracerName).Start(ctx, "authz.policy.load_for_principal",
		trace.WithAttributes(attribute.String("authz.principal_id", principalID)),
	)
	defer func() {
		if reg != nil {
			span.SetAttributes(attribute.Int("authz.policy_count", len(reg.GetAll())))
		}
		if err != nil {
			span.RecordError(err)
			span.SetStatus(codes.Error, err.Error())
		}
		span.End()
	}()

	if _, err = r.filterPrincipalsByTenant(ctx, []string{principalID}); err != nil {
		return nil, err
	}

	var grants []models.PrincipalPolicy
	grants, _, err = r.grants.ListForPrincipal(ctx, principalID, nil)
	if err != nil {
		return nil, fmt.Errorf("get policies for principal %s: %w", principalID, err)
	}

	reg = engine.NewPolicyRegistry()
	if err = r.loadGrantedPolicies(ctx, reg, grants); err != nil {
		return nil, err
	}
	return reg, nil
}

// MatchPrincipals delegates to the underlying MatchService. Useful for callers that need
// the principal IDs without loading policies (e.g. capabilities controller).
func (r *IdentityResolver) MatchPrincipals(ctx context.Context, authMaterial any, authType string) ([]string, error) {
	principalIDs, err := r.match.MatchPrincipals(ctx, authMaterial, authType)
	if err != nil {
		return nil, err
	}
	if len(principalIDs) == 0 {
		return principalIDs, nil
	}
	return r.filterPrincipalsByTenant(ctx, principalIDs)
}
