package permissions

import (
	"fmt"
	"os"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

// Permission format: {service}:{resource}:{action}
// Examples: "origin:platforms:create", "flows:pipelines:delete"
// Wildcards: "*" matches anything at that level
// Special: "*:*:*" = full access, "origin:*:*" = all origin access

// GroupMapping maps an Authentik group to a Plate role
type GroupMapping struct {
	Group string `yaml:"group"`
	Role  string `yaml:"role"`
}

// RoleDefinition defines a role with its permissions
type RoleDefinition struct {
	Description string   `yaml:"description"`
	Permissions []string `yaml:"permissions"`
}

// PermissionConfig holds the complete RBAC configuration
type PermissionConfig struct {
	GroupMappings []GroupMapping            `yaml:"group_mappings"`
	Roles         map[string]RoleDefinition `yaml:"roles"`
}

// PermissionManager handles permission checking
type PermissionManager struct {
	config *PermissionConfig
	mu     sync.RWMutex
}

var (
	defaultManager *PermissionManager
	once           sync.Once
)

// LoadFromFile loads the permission configuration from a YAML file
func LoadFromFile(path string) (*PermissionManager, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read permissions file: %w", err)
	}

	return LoadFromBytes(data)
}

// LoadFromBytes loads the permission configuration from YAML bytes
func LoadFromBytes(data []byte) (*PermissionManager, error) {
	var config PermissionConfig
	if err := yaml.Unmarshal(data, &config); err != nil {
		return nil, fmt.Errorf("failed to parse permissions YAML: %w", err)
	}

	return &PermissionManager{config: &config}, nil
}

// LoadFromEnv loads permissions from PERMISSIONS_CONFIG env var or file path
func LoadFromEnv() (*PermissionManager, error) {
	// First check for inline config
	if configData := os.Getenv("PERMISSIONS_CONFIG"); configData != "" {
		return LoadFromBytes([]byte(configData))
	}

	// Then check for file path
	configPath := os.Getenv("PERMISSIONS_FILE")
	if configPath == "" {
		configPath = "/etc/plate/permissions.yaml"
	}

	// Check if file exists
	if _, err := os.Stat(configPath); os.IsNotExist(err) {
		// Return empty manager if no config (permissive mode for dev)
		return &PermissionManager{config: &PermissionConfig{}}, nil
	}

	return LoadFromFile(configPath)
}

// GetDefault returns the default permission manager (singleton)
func GetDefault() *PermissionManager {
	once.Do(func() {
		var err error
		defaultManager, err = LoadFromEnv()
		if err != nil {
			fmt.Printf("WARNING: Failed to load permissions config: %v\n", err)
			defaultManager = &PermissionManager{config: &PermissionConfig{}}
		}
	})
	return defaultManager
}

// SetDefault sets the default permission manager (useful for testing)
func SetDefault(pm *PermissionManager) {
	defaultManager = pm
}

// GetRolesForGroups returns the Plate roles for the given Authentik groups
func (pm *PermissionManager) GetRolesForGroups(groups []string) []string {
	pm.mu.RLock()
	defer pm.mu.RUnlock()

	if pm.config == nil {
		return nil
	}

	groupSet := make(map[string]bool)
	for _, g := range groups {
		groupSet[g] = true
	}

	var roles []string
	for _, mapping := range pm.config.GroupMappings {
		if groupSet[mapping.Group] {
			roles = append(roles, mapping.Role)
		}
	}

	return roles
}

// GetPermissionsForRoles returns all permissions for the given roles
func (pm *PermissionManager) GetPermissionsForRoles(roles []string) []string {
	pm.mu.RLock()
	defer pm.mu.RUnlock()

	if pm.config == nil {
		return nil
	}

	permSet := make(map[string]bool)
	for _, role := range roles {
		if def, ok := pm.config.Roles[role]; ok {
			for _, perm := range def.Permissions {
				permSet[perm] = true
			}
		}
	}

	var permissions []string
	for perm := range permSet {
		permissions = append(permissions, perm)
	}

	return permissions
}

// GetPermissionsForGroups returns all permissions for the given Authentik groups
func (pm *PermissionManager) GetPermissionsForGroups(groups []string) []string {
	roles := pm.GetRolesForGroups(groups)
	return pm.GetPermissionsForRoles(roles)
}

// HasPermission checks if the given roles have the required permission
func (pm *PermissionManager) HasPermission(roles []string, required string) bool {
	permissions := pm.GetPermissionsForRoles(roles)
	return matchesAny(permissions, required)
}

// HasPermissionForGroups checks if the given Authentik groups have the required permission
func (pm *PermissionManager) HasPermissionForGroups(groups []string, required string) bool {
	roles := pm.GetRolesForGroups(groups)
	return pm.HasPermission(roles, required)
}

// matchesAny checks if any of the permissions match the required permission
func matchesAny(permissions []string, required string) bool {
	reqParts := strings.Split(required, ":")
	if len(reqParts) != 3 {
		return false
	}

	for _, perm := range permissions {
		if matchesPermission(perm, reqParts) {
			return true
		}
	}

	return false
}

// matchesPermission checks if a single permission matches the required parts
func matchesPermission(permission string, reqParts []string) bool {
	permParts := strings.Split(permission, ":")
	if len(permParts) != 3 {
		return false
	}

	// Check each part: service, resource, action
	for i := 0; i < 3; i++ {
		if permParts[i] != "*" && permParts[i] != reqParts[i] {
			return false
		}
	}

	return true
}

// UserPermissions holds computed permissions for a user
type UserPermissions struct {
	Groups      []string `json:"groups"`
	Roles       []string `json:"roles"`
	Permissions []string `json:"permissions"`
}

// ComputeUserPermissions computes the full permission set for a user's groups
func (pm *PermissionManager) ComputeUserPermissions(groups []string) *UserPermissions {
	roles := pm.GetRolesForGroups(groups)
	permissions := pm.GetPermissionsForRoles(roles)

	return &UserPermissions{
		Groups:      groups,
		Roles:       roles,
		Permissions: permissions,
	}
}

// Can is a convenience method to check a permission
func (up *UserPermissions) Can(permission string) bool {
	return matchesAny(up.Permissions, permission)
}

// HasRole checks if the user has a specific role
func (up *UserPermissions) HasRole(role string) bool {
	for _, r := range up.Roles {
		if r == role {
			return true
		}
	}
	return false
}

// IsAdmin checks if user has plate:admin role
func (up *UserPermissions) IsAdmin() bool {
	return up.HasRole("plate:admin")
}
