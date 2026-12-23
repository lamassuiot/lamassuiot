package store

import (
	"context"
	"errors"
	"fmt"
	"uuid"

	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
	postgres "github.com/lamassuiot/lamassuiot/v4/engines/storage/postgres"
	"gorm.io/gorm"
)

var (
	ErrPrincipalNotFound        = errors.New("principal not found")
	ErrAssociationAlreadyExists = errors.New("principal already associated to tenant")
	ErrAssociationNotFound      = errors.New("association not found")
)

// GormPrincipalStore implements both PrincipalStore and GrantStore against a *gorm.DB.
// Both interfaces must be satisfied by the same instance to share transaction context.
type GormPrincipalStore struct {
	db        *gorm.DB
	querier   *postgres.DBQuerier[models.Principal]
	ppQuerier *postgres.DBQuerier[models.PrincipalPolicy]
	tpQuerier *postgres.DBQuerier[models.TenantPrincipal]
}

// NewGormPrincipalStore creates the store. Schema is managed by RunMigrations.
func NewGormPrincipalStore(db *gorm.DB) (*GormPrincipalStore, error) {
	q, err := postgres.TableQuery[models.Principal](nil, db, "principals", "id", models.Principal{})
	if err != nil {
		return nil, err
	}
	ppq, err := postgres.TableQuery[models.PrincipalPolicy](nil, db, "principal_policies", "id", models.PrincipalPolicy{})
	if err != nil {
		return nil, err
	}

	tpq, err := postgres.TableQuery[models.TenantPrincipal](nil, db, "tenant_principals", "id", models.TenantPrincipal{})
	if err != nil {
		return nil, err
	}
	return &GormPrincipalStore{db: db, querier: q, ppQuerier: ppq, tpQuerier: tpq}, nil
}

// --- PrincipalStore ---

func (s *GormPrincipalStore) Create(ctx context.Context, p *models.Principal) error {
	if p.ID == "" {
		p.ID = uuid.NewV7().String()
	}
	if p.Name == "" {
		return fmt.Errorf("principal name is required")
	}
	if err := s.db.WithContext(ctx).Create(p).Error; err != nil {
		return fmt.Errorf("create principal: %w", err)
	}
	return nil
}

func (s *GormPrincipalStore) Get(ctx context.Context, id string) (*models.Principal, error) {
	var p models.Principal
	if err := s.db.WithContext(ctx).First(&p, "id = ?", id).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			return nil, fmt.Errorf("%w: %s", ErrPrincipalNotFound, id)
		}
		return nil, fmt.Errorf("get principal: %w", err)
	}
	return &p, nil
}

func (s *GormPrincipalStore) GetWithPolicies(ctx context.Context, id string) (*models.Principal, error) {
	var p models.Principal
	if err := s.db.WithContext(ctx).Preload("Policies").First(&p, "id = ?", id).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			return nil, fmt.Errorf("%w: %s", ErrPrincipalNotFound, id)
		}
		return nil, fmt.Errorf("get principal with policies: %w", err)
	}
	return &p, nil
}

func (s *GormPrincipalStore) List(ctx context.Context, queryParams *resources.QueryParameters) ([]*models.Principal, string, error) {
	var principals []*models.Principal
	nextBookmark, err := s.querier.SelectAll(ctx, queryParams, []postgres.GormExtraOps{}, false, func(p models.Principal) {
		cp := p
		principals = append(principals, &cp)
	})
	if err != nil {
		return nil, "", fmt.Errorf("list principals: %w", err)
	}
	return principals, nextBookmark, nil
}

func (s *GormPrincipalStore) Update(ctx context.Context, p *models.Principal) error {
	updates := map[string]any{
		"name":        p.Name,
		"description": p.Description,
		"type":        p.Type,
		"auth_config": p.AuthConfig,
		"active":      p.Active,
	}

	result := s.db.WithContext(ctx).Model(&models.Principal{}).Where("id = ?", p.ID).Updates(updates)
	if result.Error != nil {
		return fmt.Errorf("update principal: %w", result.Error)
	}
	if result.RowsAffected == 0 {
		return fmt.Errorf("%w: %s", ErrPrincipalNotFound, p.ID)
	}
	return nil
}

func (s *GormPrincipalStore) Delete(ctx context.Context, id string) error {
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("principal_id = ?", id).Delete(&models.PrincipalPolicy{}).Error; err != nil {
			return fmt.Errorf("delete principal policies: %w", err)
		}
		result := tx.Delete(&models.Principal{}, "id = ?", id)
		if result.Error != nil {
			return fmt.Errorf("delete principal: %w", result.Error)
		}
		if result.RowsAffected == 0 {
			return fmt.Errorf("%w: %s", ErrPrincipalNotFound, id)
		}
		return nil
	})
}

func (s *GormPrincipalStore) SetActive(ctx context.Context, id string, active bool) error {
	result := s.db.WithContext(ctx).Model(&models.Principal{}).Where("id = ?", id).Update("active", active)
	if result.Error != nil {
		return fmt.Errorf("set principal active: %w", result.Error)
	}
	if result.RowsAffected == 0 {
		return fmt.Errorf("%w: %s", ErrPrincipalNotFound, id)
	}
	return nil
}

func (s *GormPrincipalStore) ListByType(ctx context.Context, authType string) ([]models.Principal, error) {
	var principals []models.Principal
	if err := s.db.WithContext(ctx).Where("type = ? AND active = ?", authType, true).Find(&principals).Error; err != nil {
		return nil, fmt.Errorf("list principals by type: %w", err)
	}
	return principals, nil
}

// --- GrantStore ---

func (s *GormPrincipalStore) Grant(ctx context.Context, principalID, policyID, grantedBy string) error {
	db := s.db.WithContext(ctx)
	var existing models.PrincipalPolicy
	result := db.Where("principal_id = ? AND policy_id = ?", principalID, policyID).First(&existing)
	if result.Error == nil {
		return fmt.Errorf("policy %s already granted to principal %s", policyID, principalID)
	}
	if result.Error != gorm.ErrRecordNotFound {
		return fmt.Errorf("check existing grant: %w", result.Error)
	}
	if err := db.Create(&models.PrincipalPolicy{
		PrincipalID: principalID,
		PolicyID:    policyID,
		GrantedBy:   grantedBy,
	}).Error; err != nil {
		return fmt.Errorf("grant policy: %w", err)
	}
	return nil
}

func (s *GormPrincipalStore) Revoke(ctx context.Context, principalID, policyID string) error {
	result := s.db.WithContext(ctx).Where("principal_id = ? AND policy_id = ?", principalID, policyID).
		Delete(&models.PrincipalPolicy{})
	if result.Error != nil {
		return fmt.Errorf("revoke policy: %w", result.Error)
	}
	if result.RowsAffected == 0 {
		return fmt.Errorf("grant not found: principal=%s policy=%s", principalID, policyID)
	}
	return nil
}

func (s *GormPrincipalStore) GrantBatch(ctx context.Context, principalID string, policyIDs []string, grantedBy string) error {
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		for _, policyID := range policyIDs {
			var existing models.PrincipalPolicy
			result := tx.Where("principal_id = ? AND policy_id = ?", principalID, policyID).First(&existing)
			if result.Error == nil {
				continue // idempotent skip
			}
			if result.Error != gorm.ErrRecordNotFound {
				return fmt.Errorf("check existing grant for %s: %w", policyID, result.Error)
			}
			if err := tx.Create(&models.PrincipalPolicy{
				PrincipalID: principalID,
				PolicyID:    policyID,
				GrantedBy:   grantedBy,
			}).Error; err != nil {
				return fmt.Errorf("grant policy %s: %w", policyID, err)
			}
		}
		return nil
	})
}

func (s *GormPrincipalStore) RevokeBatch(ctx context.Context, principalID string, policyIDs []string) error {
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		for _, policyID := range policyIDs {
			if err := tx.Where("principal_id = ? AND policy_id = ?", principalID, policyID).
				Delete(&models.PrincipalPolicy{}).Error; err != nil {
				return fmt.Errorf("revoke policy %s: %w", policyID, err)
			}
		}
		return nil
	})
}

func (s *GormPrincipalStore) Has(ctx context.Context, principalID, policyID string) (bool, error) {
	var count int64
	if err := s.db.WithContext(ctx).Model(&models.PrincipalPolicy{}).
		Where("principal_id = ? AND policy_id = ?", principalID, policyID).
		Count(&count).Error; err != nil {
		return false, fmt.Errorf("check policy grant: %w", err)
	}
	return count > 0, nil
}

func (s *GormPrincipalStore) ListForPrincipal(ctx context.Context, principalID string, queryParams *resources.QueryParameters) ([]models.PrincipalPolicy, string, error) {
	var rows []models.PrincipalPolicy
	filter := postgres.GormExtraOps{Query: "principal_id = ?", AdditionalWhere: []any{principalID}}
	// nil queryParams means "load everything" (e.g. internal auth resolution); paginate only when params provided.
	exhaustive := queryParams == nil
	nextBookmark, err := s.ppQuerier.SelectAll(ctx, queryParams, []postgres.GormExtraOps{filter}, exhaustive, func(pp models.PrincipalPolicy) {
		rows = append(rows, pp)
	})
	if err != nil {
		return nil, "", fmt.Errorf("list grants for principal: %w", err)
	}
	return rows, nextBookmark, nil
}

func (s *GormPrincipalStore) ListForPolicy(ctx context.Context, policyID string) ([]*models.Principal, error) {
	db := s.db.WithContext(ctx)
	var rows []models.PrincipalPolicy
	if err := db.Where("policy_id = ?", policyID).Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("list grants for policy: %w", err)
	}
	out := make([]*models.Principal, 0, len(rows))
	for _, r := range rows {
		var p models.Principal
		if err := db.First(&p, "id = ?", r.PrincipalID).Error; err != nil {
			continue // principal deleted; skip silently
		}
		out = append(out, &p)
	}
	return out, nil
}

func (s *GormPrincipalStore) CountForPrincipal(ctx context.Context, principalID string) (int64, error) {
	var count int64
	if err := s.db.WithContext(ctx).Model(&models.PrincipalPolicy{}).
		Where("principal_id = ?", principalID).Count(&count).Error; err != nil {
		return 0, fmt.Errorf("count grants for principal: %w", err)
	}
	return count, nil
}

func (s *GormPrincipalStore) CountForPolicy(ctx context.Context, policyID string) (int64, error) {
	var count int64
	if err := s.db.WithContext(ctx).Model(&models.PrincipalPolicy{}).
		Where("policy_id = ?", policyID).Count(&count).Error; err != nil {
		return 0, fmt.Errorf("count grants for policy: %w", err)
	}
	return count, nil
}

func (s *GormPrincipalStore) Associate(ctx context.Context, tenantID, principalID, associatedBy string) error {
	db := s.db.WithContext(ctx)
	var existing models.TenantPrincipal
	result := db.Where("tenant_id = ? AND principal_id = ?", tenantID, principalID).First(&existing)
	if result.Error == nil {
		return fmt.Errorf("%w: tenant=%s principal=%s", ErrAssociationAlreadyExists, tenantID, principalID)
	}
	if result.Error != gorm.ErrRecordNotFound {
		return fmt.Errorf("check existing association: %w", result.Error)
	}
	if err := db.Create(&models.TenantPrincipal{
		TenantID:     tenantID,
		PrincipalID:  principalID,
		AssociatedBy: associatedBy,
	}).Error; err != nil {
		return fmt.Errorf("associate principal: %w", err)
	}
	return nil
}

func (s *GormPrincipalStore) Disassociate(ctx context.Context, tenantID, principalID string) error {
	result := s.db.WithContext(ctx).Where("tenant_id = ? AND principal_id = ?", tenantID, principalID).
		Delete(&models.TenantPrincipal{})
	if result.Error != nil {
		return fmt.Errorf("disassociate principal: %w", result.Error)
	}
	if result.RowsAffected == 0 {
		return fmt.Errorf("%w: tenant=%s principal=%s", ErrAssociationNotFound, tenantID, principalID)
	}
	return nil
}

func (s *GormPrincipalStore) ListForTenant(ctx context.Context, tenantID string, queryParams *resources.QueryParameters) ([]models.TenantPrincipal, string, error) {
	var rows []models.TenantPrincipal
	filter := postgres.GormExtraOps{Query: "tenant_id = ?", AdditionalWhere: []any{tenantID}}
	// nil queryParams means "load everything" (e.g. internal auth resolution); paginate only when params provided.
	exhaustive := queryParams == nil
	nextBookmark, err := s.tpQuerier.SelectAll(ctx, queryParams, []postgres.GormExtraOps{filter}, exhaustive, func(tp models.TenantPrincipal) {
		rows = append(rows, tp)
	})
	if err != nil {
		return nil, "", fmt.Errorf("list associations for tenant: %w", err)
	}
	return rows, nextBookmark, nil
}

func (s *GormPrincipalStore) IsAssociated(ctx context.Context, tenantID, principalID string) (bool, error) {
	var count int64
	if err := s.db.WithContext(ctx).Model(&models.TenantPrincipal{}).
		Where("tenant_id = ? AND principal_id = ?", tenantID, principalID).Count(&count).Error; err != nil {
		return false, fmt.Errorf("check association: %w", err)
	}
	return count > 0, nil
}

func (s *GormPrincipalStore) ListTenantIDsForPrincipals(ctx context.Context, principalIDs []string) ([]string, error) {
	var tenantIDs []string
	if err := s.db.WithContext(ctx).Model(&models.TenantPrincipal{}).
		Where("principal_id IN ?", principalIDs).Distinct().Pluck("tenant_id", &tenantIDs).Error; err != nil {
		return nil, fmt.Errorf("list tenants for principals: %w", err)
	}
	return tenantIDs, nil
}
