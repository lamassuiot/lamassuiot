package errs

import "errors"

var (
	ErrInvalidTenant              error = errors.New("invalid tenant")
	ErrTenantNotFound             error = errors.New("tenant not found")
	ErrTenantContextRequired      error = errors.New("tenant context required")
	ErrTenantContextInvalid       error = errors.New("invalid tenant context")
	ErrTenantResourceAccessDenied error = errors.New("tenant resource access denied")

	ErrOrganizationNotFound          error = errors.New("organization not found")
	ErrInstanceNotFound              error = errors.New("instance not found")
	ErrTenantAlreadyExists           error = errors.New("tenant already exists")
	ErrInvalidTenantStatusTransition error = errors.New("tenant status transition is not allowed")
)
