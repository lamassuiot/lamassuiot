package service

import (
	"context"
	"errors"
	"fmt"

	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/engine"
	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/store"
	coremodels "github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
	"gorm.io/gorm"
)

var ErrTenantDeleted = errors.New("tenant is deleted")

// PrincipalManager is a facade over GormPrincipalStore and MatchService.
type PrincipalManager struct {
	store         *store.GormPrincipalStore
	matchService  *store.MatchService
	tenantCatalog *store.TenantCatalog
}

type PrincipalManagerOption func(*PrincipalManager)

func WithTenantCatalog(catalog *store.TenantCatalog) PrincipalManagerOption {
	return func(pm *PrincipalManager) { pm.tenantCatalog = catalog }
}

// NewPrincipalManager creates a PrincipalManager backed by the given Postgres DB.
// jwksURL and insecureSkipJWTVerify are forwarded to the OIDC matcher; when
// insecureSkipJWTVerify is true, token signatures are not verified.
func NewPrincipalManager(db *gorm.DB, jwksURL string, insecureSkipJWTVerify bool, opts ...PrincipalManagerOption) (*PrincipalManager, error) {
	s, err := store.NewGormPrincipalStore(db)
	if err != nil {
		return nil, err
	}
	ms, err := store.DefaultMatchService(s, jwksURL, insecureSkipJWTVerify)
	if err != nil {
		return nil, err
	}
	pm := &PrincipalManager{
		store:        s,
		matchService: ms,
	}
	for _, opt := range opts {
		opt(pm)
	}
	return pm, nil
}

// --- Principal CRUD ---

func (m *PrincipalManager) CreatePrincipal(ctx context.Context, p *models.Principal) error {
	return m.store.Create(ctx, p)
}

func (m *PrincipalManager) GetPrincipal(ctx context.Context, id string) (*models.Principal, error) {
	return m.store.Get(ctx, id)
}

func (m *PrincipalManager) GetPrincipalWithPolicies(ctx context.Context, id string) (*models.Principal, error) {
	return m.store.GetWithPolicies(ctx, id)
}

func (m *PrincipalManager) ListPrincipals(ctx context.Context, queryParams *resources.QueryParameters) ([]*models.Principal, string, error) {
	return m.store.List(ctx, queryParams)
}

func (m *PrincipalManager) UpdatePrincipal(ctx context.Context, p *models.Principal) error {
	return m.store.Update(ctx, p)
}

func (m *PrincipalManager) DeletePrincipal(ctx context.Context, id string) error {
	return m.store.Delete(ctx, id)
}

func (m *PrincipalManager) SetPrincipalActive(ctx context.Context, id string, active bool) error {
	return m.store.SetActive(ctx, id, active)
}

// --- Policy grants ---

func (m *PrincipalManager) GrantPolicy(ctx context.Context, principalID, policyID, grantedBy string) error {
	if _, err := m.store.Get(ctx, principalID); err != nil {
		return err
	}
	return m.store.Grant(ctx, principalID, policyID, grantedBy)
}

func (m *PrincipalManager) RevokePolicy(ctx context.Context, principalID, policyID string) error {
	return m.store.Revoke(ctx, principalID, policyID)
}

func (m *PrincipalManager) GrantPolicies(ctx context.Context, principalID string, policyIDs []string, grantedBy string) error {
	return m.store.GrantBatch(ctx, principalID, policyIDs, grantedBy)
}

func (m *PrincipalManager) RevokePolicies(ctx context.Context, principalID string, policyIDs []string) error {
	return m.store.RevokeBatch(ctx, principalID, policyIDs)
}

func (m *PrincipalManager) HasPolicy(ctx context.Context, principalID, policyID string) (bool, error) {
	return m.store.Has(ctx, principalID, policyID)
}

func (m *PrincipalManager) GetPrincipalPolicies(ctx context.Context, principalID string, queryParams *resources.QueryParameters) ([]models.PrincipalPolicy, string, error) {
	return m.store.ListForPrincipal(ctx, principalID, queryParams)
}

func (m *PrincipalManager) GetPolicyPrincipals(ctx context.Context, policyID string) ([]*models.Principal, error) {
	return m.store.ListForPolicy(ctx, policyID)
}

func (m *PrincipalManager) CountPrincipalPolicies(ctx context.Context, principalID string) (int64, error) {
	return m.store.CountForPrincipal(ctx, principalID)
}

func (m *PrincipalManager) CountPolicyPrincipals(ctx context.Context, policyID string) (int64, error) {
	return m.store.CountForPolicy(ctx, policyID)
}

func (m *PrincipalManager) AssociatePrincipal(ctx context.Context, tenantID, principalID, associatedBy string) error {
	if m.tenantCatalog == nil {
		return errors.New("tenant catalog not configured")
	}
	if _, err := m.store.Get(ctx, principalID); err != nil {
		return err
	}
	status, err := m.tenantCatalog.GetTenantStatus(ctx, tenantID)
	if err != nil {
		return err
	}
	if status == coremodels.TenantDeleted {
		return fmt.Errorf("%w: %s", ErrTenantDeleted, tenantID)
	}
	return m.store.Associate(ctx, tenantID, principalID, associatedBy)
}

func (m *PrincipalManager) DisassociatePrincipal(ctx context.Context, tenantID, principalID string) error {
	return m.store.Disassociate(ctx, tenantID, principalID)
}

func (m *PrincipalManager) GetTenantPrincipals(ctx context.Context, tenantID string, queryParams *resources.QueryParameters) ([]models.TenantPrincipal, string, error) {
	return m.store.ListForTenant(ctx, tenantID, queryParams)
}

func (m *PrincipalManager) GetAccessibleTenants(ctx context.Context, principalIDs []string) ([]coremodels.Tenant, error) {
	if m.tenantCatalog == nil {
		return nil, ErrTenantCheckUnavailable
	}
	tenantIDs, err := m.store.ListTenantIDsForPrincipals(ctx, principalIDs)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTenantCheckUnavailable, err)
	}
	tenants, err := m.tenantCatalog.ListActiveTenants(ctx, tenantIDs)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTenantCheckUnavailable, err)
	}
	return tenants, nil
}

// NewIdentityResolver creates an IdentityResolver wired to this manager's store and
// match service.
func (m *PrincipalManager) NewIdentityResolver(policies *PolicyManager) *IdentityResolver {
	resolver := NewIdentityResolver(m.matchService, m.store, policies)
	if m.tenantCatalog != nil {
		resolver.SetTenantPrincipalChecker(NewTenantAccessChecker(m.tenantCatalog, m.store))
	}
	return resolver
}

// --- Auth matching ---

func (m *PrincipalManager) MatchPrincipals(ctx context.Context, authMaterial any, authType string) ([]string, error) {
	return m.matchService.MatchPrincipals(ctx, authMaterial, authType)
}

func (m *PrincipalManager) MatchSubjects(ctx context.Context, authMaterial any, authType string) ([]engine.ResolvedSubject, error) {
	return m.matchService.MatchSubjects(ctx, authMaterial, authType)
}
