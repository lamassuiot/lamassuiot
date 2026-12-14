package audit

import (
	"context"
	"errors"
	"testing"

	baudit "github.com/lamassuiot/lamassuiot/v4/backend/pkg/middlewares/audit"
	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/service"
	"github.com/lamassuiot/lamassuiot/v4/core"
	"github.com/stretchr/testify/require"
)

type subjectCapture struct{ subject *string }

func (c *subjectCapture) PublishCloudEvent(ctx context.Context, _ any) {
	subject, _ := ctx.Value(core.LamassuContextKeyEventSubject).(string)
	c.subject = &subject
}

// The services generate the ID of a principal or policy created without one.
type generatingPrincipals struct{ service.PrincipalService }

func (generatingPrincipals) CreatePrincipal(_ context.Context, p *models.Principal) error {
	p.ID = "generated"
	return nil
}
func (generatingPrincipals) UpdatePrincipal(context.Context, *models.Principal) error { return nil }
func (generatingPrincipals) DeletePrincipal(context.Context, string) error            { return nil }
func (generatingPrincipals) GrantPolicy(context.Context, string, string, string) error {
	return nil
}
func (generatingPrincipals) RevokePolicy(context.Context, string, string) error { return nil }

type generatingPolicies struct{ service.PolicyService }

func (generatingPolicies) CreatePolicy(_ context.Context, p *models.Policy) error {
	p.ID = "generated"
	return nil
}
func (generatingPolicies) UpdatePolicy(context.Context, *models.Policy) error { return nil }
func (generatingPolicies) DeletePolicy(context.Context, string) error         { return nil }

// Each audit record names its own resource, never the subject of an
// enclosing operation.
func TestAuthzAuditRecordsNameTheirResource(t *testing.T) {
	enclosing := context.WithValue(context.Background(), core.LamassuContextKeyEventSubject, "dms/enclosing-operation")
	newPrincipals := func(c *subjectCapture) service.PrincipalService {
		return NewPrincipalAuditPublisher(*baudit.NewAuditPublisher(c))(generatingPrincipals{})
	}
	newPolicies := func(c *subjectCapture) service.PolicyService {
		return NewPolicyAuditPublisher(*baudit.NewAuditPublisher(c))(generatingPolicies{})
	}
	for _, test := range []struct {
		name string
		call func(*subjectCapture) error
		want string
	}{
		{"CreatePrincipal", func(c *subjectCapture) error { return newPrincipals(c).CreatePrincipal(enclosing, &models.Principal{}) }, "principal/generated"},
		{"UpdatePrincipal", func(c *subjectCapture) error {
			return newPrincipals(c).UpdatePrincipal(enclosing, &models.Principal{ID: "p1"})
		}, "principal/p1"},
		{"DeletePrincipal", func(c *subjectCapture) error { return newPrincipals(c).DeletePrincipal(enclosing, "p1") }, "principal/p1"},
		{"GrantPolicy", func(c *subjectCapture) error { return newPrincipals(c).GrantPolicy(enclosing, "p1", "pol1", "admin") }, "principal/p1/policy/pol1"},
		{"RevokePolicy", func(c *subjectCapture) error { return newPrincipals(c).RevokePolicy(enclosing, "p1", "pol1") }, "principal/p1/policy/pol1"},
		{"CreatePolicy", func(c *subjectCapture) error { return newPolicies(c).CreatePolicy(enclosing, &models.Policy{}) }, "policy/generated"},
		{"UpdatePolicy", func(c *subjectCapture) error {
			return newPolicies(c).UpdatePolicy(enclosing, &models.Policy{ID: "pol1"})
		}, "policy/pol1"},
		{"DeletePolicy", func(c *subjectCapture) error { return newPolicies(c).DeletePolicy(enclosing, "pol1") }, "policy/pol1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			c := &subjectCapture{}
			require.NoError(t, test.call(c))
			require.NotNil(t, c.subject, "no audit record was published")
			require.Equal(t, test.want, *c.subject)
		})
	}
}

// A service that fails before generating any ID.
type failingPrincipals struct{ generatingPrincipals }

func (failingPrincipals) CreatePrincipal(context.Context, *models.Principal) error {
	return errors.New("failed")
}

type failingPolicies struct{ generatingPolicies }

func (failingPolicies) CreatePolicy(context.Context, *models.Policy) error {
	return errors.New("failed")
}

// With no id known, an audit record names no resource rather than a bare
// prefix such as "principal/".
func TestAuthzAuditRecordsWithoutIDNameNoResource(t *testing.T) {
	ctx := context.Background()
	principals := func(c *subjectCapture, next service.PrincipalService) service.PrincipalService {
		return NewPrincipalAuditPublisher(*baudit.NewAuditPublisher(c))(next)
	}
	policies := func(c *subjectCapture, next service.PolicyService) service.PolicyService {
		return NewPolicyAuditPublisher(*baudit.NewAuditPublisher(c))(next)
	}
	for name, call := range map[string]func(*subjectCapture){
		"CreatePrincipal failed": func(c *subjectCapture) {
			_ = principals(c, failingPrincipals{}).CreatePrincipal(ctx, &models.Principal{})
		},
		"UpdatePrincipal": func(c *subjectCapture) {
			_ = principals(c, generatingPrincipals{}).UpdatePrincipal(ctx, &models.Principal{})
		},
		"DeletePrincipal": func(c *subjectCapture) { _ = principals(c, generatingPrincipals{}).DeletePrincipal(ctx, "") },
		"GrantPolicy no principal": func(c *subjectCapture) {
			_ = principals(c, generatingPrincipals{}).GrantPolicy(ctx, "", "pol1", "admin")
		},
		"RevokePolicy no policy": func(c *subjectCapture) { _ = principals(c, generatingPrincipals{}).RevokePolicy(ctx, "p1", "") },
		"CreatePolicy failed":    func(c *subjectCapture) { _ = policies(c, failingPolicies{}).CreatePolicy(ctx, &models.Policy{}) },
		"UpdatePolicy":           func(c *subjectCapture) { _ = policies(c, generatingPolicies{}).UpdatePolicy(ctx, &models.Policy{}) },
		"DeletePolicy":           func(c *subjectCapture) { _ = policies(c, generatingPolicies{}).DeletePolicy(ctx, "") },
	} {
		t.Run(name, func(t *testing.T) {
			c := &subjectCapture{}
			call(c)
			require.NotNil(t, c.subject, "no audit record was published")
			require.Empty(t, *c.subject)
		})
	}
}
