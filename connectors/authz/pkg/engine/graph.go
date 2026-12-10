// SPDX-License-Identifier: AGPL-3.0-only

package engine

import (
	"errors"
	"fmt"
	"io"

	"github.com/sirupsen/logrus"

	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/models"
)

// GraphNode represents a node in the authorization graph
type GraphNode struct {
	EntityType string
	Relations  map[string]*GraphEdge // via -> edge
}

// GraphEdge represents a directed edge in the authorization graph
type GraphEdge struct {
	From               string   // source entity type
	To                 string   // target entity type
	Actions            []string // allowed actions through this edge
	ForeignKey         string   // join column in the target table: the schema relation's foreign_key, enforced or only logical
	TableName          string   // target table name
	QualifiedTableName string   // schema-qualified table name (schema.table)
	PrimaryKey         string   // target primary key
}

// AuthorizationGraph represents the complete entity relationship graph
type AuthorizationGraph struct {
	nodes  map[string]*GraphNode
	logger *logrus.Entry
}

// GraphOption configures an AuthorizationGraph.
type GraphOption func(*AuthorizationGraph)

// WithGraphLogger sets the logger the graph reports skipped rules and relations to.
func WithGraphLogger(l *logrus.Entry) GraphOption {
	return func(g *AuthorizationGraph) {
		if l != nil {
			g.logger = l
		}
	}
}

// NewAuthorizationGraph creates a new authorization graph
func NewAuthorizationGraph(opts ...GraphOption) *AuthorizationGraph {
	nop := logrus.New()
	nop.SetOutput(io.Discard)
	g := &AuthorizationGraph{
		nodes:  make(map[string]*GraphNode),
		logger: logrus.NewEntry(nop),
	}
	for _, opt := range opts {
		opt(g)
	}
	return g
}

// BuildFromPoliciesAndSchemas constructs the graph from policy and schema definitions
func (g *AuthorizationGraph) BuildFromPoliciesAndSchemas(policies *PolicyRegistry, schemas *SchemaRegistry) error {
	g.createSchemaNodes(schemas)
	if err := g.buildPolicyEdges(policies, schemas); err != nil {
		return err
	}
	g.addUserOwnershipEdges(schemas)
	return nil
}

func (g *AuthorizationGraph) createSchemaNodes(schemas *SchemaRegistry) {
	for qualifiedType, schema := range schemas.GetAll() {
		if _, exists := g.nodes[qualifiedType]; !exists {
			g.nodes[qualifiedType] = &GraphNode{EntityType: qualifiedType, Relations: make(map[string]*GraphEdge)}
		}
		if _, exists := g.nodes[schema.EntityType]; !exists {
			g.nodes[schema.EntityType] = &GraphNode{EntityType: schema.EntityType, Relations: make(map[string]*GraphEdge)}
		}
	}
	g.nodes["user"] = &GraphNode{EntityType: "user", Relations: make(map[string]*GraphEdge)}
}

func (g *AuthorizationGraph) buildPolicyEdges(policies *PolicyRegistry, schemas *SchemaRegistry) error {
	for _, policy := range policies.GetAll() {
		for _, rule := range policy.Rules {
			matchedSchemas := 0
			for _, schema := range schemas.GetAll() {
				if !ruleMatchesSchema(rule, schema) {
					continue
				}
				matchedSchemas++
				concreteRule := concretizeRuleForSchema(rule, schema)
				if err := g.addRuleEdges(policy.ID, concreteRule.QualifiedEntityType(), concreteRule.Namespace, concreteRule, schemas); err != nil {
					return err
				}
			}
			if matchedSchemas == 0 && (rule.SchemaName == "*" || rule.EntityType == "*") {
				g.logger.WithFields(logrus.Fields{
					"policy_id": policy.ID, "namespace": rule.Namespace,
					"schema_name": rule.SchemaName, "entity_type": rule.EntityType,
				}).Warn("wildcard rule matched no schemas (skipping rule)")
			}
		}
	}
	return nil
}

func (g *AuthorizationGraph) addUserOwnershipEdges(schemas *SchemaRegistry) {
	for _, schema := range schemas.GetAll() {
		for _, relConfig := range schema.Relations {
			if relConfig.TargetEntity != "user" {
				continue
			}
			edge := &GraphEdge{
				From: schema.QualifiedEntityType(), To: "user",
				ForeignKey: relConfig.ForeignKey, TableName: schema.TableName,
				QualifiedTableName: schema.QualifiedTableName(), PrimaryKey: schema.PrimaryKeys[0],
			}
			qualifiedType := schema.QualifiedEntityType()
			key := edgeKey(edge.To, edge.ForeignKey)
			if g.nodes[qualifiedType] != nil {
				g.nodes[qualifiedType].Relations[key] = edge
			}
			if g.nodes[schema.EntityType] != nil {
				g.nodes[schema.EntityType].Relations[key] = edge
			}
		}
	}
}

// addRuleEdges adds edges from a policy's relations
func (g *AuthorizationGraph) addRuleEdges(policyID string, entityType string, namespace string, rule *models.Rule, schemas *SchemaRegistry) error {
	return g.addRelationEdges(policyID, entityType, namespace, rule.Relations, schemas)
}

// addRelationEdges recursively adds edges from relation policies
func (g *AuthorizationGraph) addRelationEdges(policyID string, fromEntity string, fromNamespace string, relations []models.RelationRule, schemas *SchemaRegistry) error {
	for _, rel := range relations {
		targetEntityType := rel.QualifiedTo()
		targetSchema := findSchemaForRelation(fromNamespace, targetEntityType, schemas)
		if targetSchema == nil {
			return fmt.Errorf("schema not found for namespace=%s, entityType=%s", fromNamespace, targetEntityType)
		}

		// Resolve via against the schema instead of using the policy's string as a JOIN column;
		// a relation the schema doesn't declare grants nothing and is skipped, not fatal.
		foreignKey, err := resolveRelationForeignKey(fromEntity, fromNamespace, rel.Via, targetSchema, schemas)
		if errors.Is(err, ErrUndeclaredVia) {
			g.logger.WithFields(logrus.Fields{
				"policy_id": policyID, "from": fromEntity, "to": targetEntityType, "via": rel.Via,
			}).Warnf("skipping relation that grants nothing: %v", err)
			continue
		}
		if err != nil {
			return err
		}

		edge := &GraphEdge{
			From: fromEntity, To: targetEntityType,
			Actions: rel.Actions, ForeignKey: foreignKey,
			TableName: targetSchema.TableName, QualifiedTableName: targetSchema.QualifiedTableName(),
			PrimaryKey: targetSchema.PrimaryKeys[0],
		}
		if g.nodes[fromEntity] != nil {
			// Keyed by the resolved join column, so every via spelling of one relation shares this edge.
			key := edgeKey(edge.To, edge.ForeignKey)
			if existingEdge, exists := g.nodes[fromEntity].Relations[key]; exists {
				mergeEdgeActions(existingEdge, rel.Actions)
			} else {
				g.nodes[fromEntity].Relations[key] = edge
			}
		}
		if len(rel.Relations) > 0 {
			if err := g.addRelationEdges(policyID, targetEntityType, fromNamespace, rel.Relations, schemas); err != nil {
				return err
			}
		}
	}
	return nil
}

// edgeKey identifies an edge within its source node by target and join column, which together fix
// the JOIN filter.go emits. The column alone is not unique: several targets can declare the same
// column towards one entity, and an ownership column to user can share its name with a relation's.
func edgeKey(to, foreignKey string) string {
	return to + "|" + foreignKey
}

func findSchemaForRelation(namespace, entityType string, schemas *SchemaRegistry) *SchemaDefinition {
	for _, schema := range schemas.GetAll() {
		if schema.ConfigSchema == namespace && schema.QualifiedEntityType() == entityType {
			return schema
		}
	}
	return nil
}

// ErrUndeclaredVia is returned when a relation's via names no relation declared by the schemas.
var ErrUndeclaredVia = errors.New("relation via is not declared by the schema")

// resolveRelationForeignKey returns the schema's own foreign key for via (a relation name or its FK
// column) declared by the target schema, the only direction the JOIN in filter.go can express.
func resolveRelationForeignKey(fromEntity, fromNamespace, via string, targetSchema *SchemaDefinition, schemas *SchemaRegistry) (string, error) {
	fromSchema := findSchemaForRelation(fromNamespace, fromEntity, schemas)
	if fromSchema == nil {
		return "", fmt.Errorf("schema not found for namespace=%s, entityType=%s", fromNamespace, fromEntity)
	}
	for _, relConfig := range targetSchema.Relations {
		if (relConfig.ForeignKey == via || relConfig.Name == via) && relConfig.TargetEntity == fromSchema.EntityType {
			return relConfig.ForeignKey, nil
		}
	}
	return "", fmt.Errorf("%w: %q between %s and %s", ErrUndeclaredVia, via, fromEntity, targetSchema.QualifiedEntityType())
}

func mergeEdgeActions(edge *GraphEdge, newActions []string) {
	actionSet := make(map[string]bool, len(edge.Actions))
	for _, a := range edge.Actions {
		actionSet[a] = true
	}
	for _, a := range newActions {
		if !actionSet[a] {
			edge.Actions = append(edge.Actions, a)
		}
	}
}

// FindPathsToUser finds all paths from an entity type to user ownership
// Returns list of paths, where each path is a list of edges
func (g *AuthorizationGraph) FindPathsToUser(fromEntity string, action string, maxDepth int) [][]*GraphEdge {
	var paths [][]*GraphEdge
	var currentPath []*GraphEdge
	visited := make(map[string]bool)

	g.dfsToUser(fromEntity, action, currentPath, visited, &paths, 0, maxDepth)
	return paths
}

// dfsToUser performs depth-first search to find paths to user
func (g *AuthorizationGraph) dfsToUser(current string, action string, currentPath []*GraphEdge, visited map[string]bool, paths *[][]*GraphEdge, depth int, maxDepth int) {
	if depth > maxDepth {
		return
	}

	if visited[current] {
		return
	}

	// Mark as visited
	visited[current] = true
	defer func() { visited[current] = false }()

	node := g.nodes[current]
	if node == nil {
		return
	}

	// Check each edge from this node
	for _, edge := range node.Relations {
		// Check if this edge supports the action
		if edge.To == "user" || g.edgeSupportsAction(edge, action) {
			// Add edge to current path
			newPath := append(currentPath, edge)

			if edge.To == "user" {
				// Found a path to user
				pathCopy := make([]*GraphEdge, len(newPath))
				copy(pathCopy, newPath)
				*paths = append(*paths, pathCopy)
			} else {
				// Continue searching
				g.dfsToUser(edge.To, action, newPath, visited, paths, depth+1, maxDepth)
			}
		}
	}
}

// edgeSupportsAction checks if an edge supports a specific action
func (g *AuthorizationGraph) edgeSupportsAction(edge *GraphEdge, action string) bool {
	for _, a := range edge.Actions {
		if a == "*" || a == action {
			return true
		}
	}
	return false
}

// FindPathsBetween finds all paths from source entity to target entity
func (g *AuthorizationGraph) FindPathsBetween(from string, to string, action string, maxDepth int) [][]*GraphEdge {
	var paths [][]*GraphEdge
	var currentPath []*GraphEdge
	visited := make(map[string]bool)

	g.dfsBetween(from, to, action, currentPath, visited, &paths, 0, maxDepth)
	return paths
}

// dfsBetween performs depth-first search between two entity types
func (g *AuthorizationGraph) dfsBetween(current string, target string, action string, currentPath []*GraphEdge, visited map[string]bool, paths *[][]*GraphEdge, depth int, maxDepth int) {
	if depth > maxDepth {
		return
	}

	if current == target {
		// Found a path - verify the last edge supports the action
		if len(currentPath) > 0 {
			lastEdge := currentPath[len(currentPath)-1]
			if g.edgeSupportsAction(lastEdge, action) {
				pathCopy := make([]*GraphEdge, len(currentPath))
				copy(pathCopy, currentPath)
				*paths = append(*paths, pathCopy)
			}
		}
		return
	}

	if visited[current] {
		return
	}

	visited[current] = true
	defer func() { visited[current] = false }()

	node := g.nodes[current]
	if node == nil {
		return
	}

	for _, edge := range node.Relations {
		// Follow all edges to explore paths
		// Action check will be done only on the final edge when we reach the target
		newPath := append(currentPath, edge)
		g.dfsBetween(edge.To, target, action, newPath, visited, paths, depth+1, maxDepth)
	}
}

// GetNode returns a node by entity type
func (g *AuthorizationGraph) GetNode(entityType string) *GraphNode {
	return g.nodes[entityType]
}

// GetAllNodes returns all nodes in the graph
func (g *AuthorizationGraph) GetAllNodes() map[string]*GraphNode {
	return g.nodes
}
