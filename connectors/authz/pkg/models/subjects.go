package models

// Subjects name the authz resource an event or an audit record is about. The
// event and audit publishers build them with these functions so that both name
// a resource the same way.

func PrincipalSubject(principalID string) string { return "principal/" + principalID }
func PolicySubject(policyID string) string       { return "policy/" + policyID }

// PrincipalPolicySubject names the grant of a policy to a principal.
func PrincipalPolicySubject(principalID, policyID string) string {
	return PrincipalSubject(principalID) + "/" + PolicySubject(policyID)
}
