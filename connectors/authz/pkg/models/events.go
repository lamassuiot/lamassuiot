// SPDX-License-Identifier: AGPL-3.0-only

package models

import coremodels "github.com/lamassuiot/lamassuiot/v4/core/pkg/models"

const AuthzSource = "service/authz"

// OtelTracerName is the OTEL instrumentation scope name shared by all authz packages.
const OtelTracerName = "github.com/lamassuiot/lamassuiot/v4/connectors/authz"

const (
	EventCreatePrincipalKey coremodels.EventType = "authz.principal.create"
	EventUpdatePrincipalKey coremodels.EventType = "authz.principal.update"
	EventDeletePrincipalKey coremodels.EventType = "authz.principal.delete"
	EventGrantPolicyKey     coremodels.EventType = "authz.principal.policy.grant"
	EventRevokePolicyKey    coremodels.EventType = "authz.principal.policy.revoke"

	EventCreatePolicyKey coremodels.EventType = "authz.policy.create"
	EventUpdatePolicyKey coremodels.EventType = "authz.policy.update"
	EventDeletePolicyKey coremodels.EventType = "authz.policy.delete"
)
