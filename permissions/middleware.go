package permissions

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

// PermissionMiddleware creates a middleware that computes and attaches user permissions
// It reads groups from the JWT claims (set by auth middleware) and computes permissions
func PermissionMiddleware(pm *PermissionManager) gin.HandlerFunc {
	return func(c *gin.Context) {
		// Get user context from auth middleware
		userCtx, exists := c.Get("user_context")
		if !exists {
			c.Next()
			return
		}

		// Extract groups from claims
		var groups []string
		if uc, ok := userCtx.(interface{ GetClaims() map[string]interface{} }); ok {
			claims := uc.GetClaims()
			groups = extractGroups(claims)
		} else if claims, ok := c.Get("claims"); ok {
			if claimsMap, ok := claims.(map[string]interface{}); ok {
				groups = extractGroups(claimsMap)
			}
		}

		// Compute permissions
		userPerms := pm.ComputeUserPermissions(groups)
		c.Set("user_permissions", userPerms)
		c.Set("user_groups", groups)

		c.Next()
	}
}

// RequirePermission creates a middleware that requires a specific permission
func RequirePermission(pm *PermissionManager, permission string) gin.HandlerFunc {
	return func(c *gin.Context) {
		userPerms, exists := c.Get("user_permissions")
		if !exists {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
				"error":   "Access denied",
				"message": "No permissions found",
			})
			return
		}

		up, ok := userPerms.(*UserPermissions)
		if !ok {
			c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{
				"error": "Invalid permissions context",
			})
			return
		}

		if !up.Can(permission) {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
				"error":      "Access denied",
				"message":    "You don't have permission to perform this action",
				"required":   permission,
				"your_roles": up.Roles,
			})
			return
		}

		c.Next()
	}
}

// RequireAnyPermission creates a middleware that requires any of the specified permissions
func RequireAnyPermission(pm *PermissionManager, permissions ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		userPerms, exists := c.Get("user_permissions")
		if !exists {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
				"error":   "Access denied",
				"message": "No permissions found",
			})
			return
		}

		up, ok := userPerms.(*UserPermissions)
		if !ok {
			c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{
				"error": "Invalid permissions context",
			})
			return
		}

		for _, perm := range permissions {
			if up.Can(perm) {
				c.Next()
				return
			}
		}

		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
			"error":      "Access denied",
			"message":    "You don't have permission to perform this action",
			"required":   permissions,
			"your_roles": up.Roles,
		})
	}
}

// RequireRole creates a middleware that requires a specific role
func RequireRole(pm *PermissionManager, role string) gin.HandlerFunc {
	return func(c *gin.Context) {
		userPerms, exists := c.Get("user_permissions")
		if !exists {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
				"error":   "Access denied",
				"message": "No permissions found",
			})
			return
		}

		up, ok := userPerms.(*UserPermissions)
		if !ok {
			c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{
				"error": "Invalid permissions context",
			})
			return
		}

		if !up.HasRole(role) {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
				"error":      "Access denied",
				"message":    "You don't have the required role",
				"required":   role,
				"your_roles": up.Roles,
			})
			return
		}

		c.Next()
	}
}

// RequireAdmin creates a middleware that requires plate:admin role
func RequireAdmin(pm *PermissionManager) gin.HandlerFunc {
	return RequireRole(pm, "plate:admin")
}

// GetUserPermissions extracts user permissions from the Gin context
func GetUserPermissions(c *gin.Context) *UserPermissions {
	if up, exists := c.Get("user_permissions"); exists {
		if userPerms, ok := up.(*UserPermissions); ok {
			return userPerms
		}
	}
	return nil
}

// GetUserGroups extracts user groups from the Gin context
func GetUserGroups(c *gin.Context) []string {
	if groups, exists := c.Get("user_groups"); exists {
		if g, ok := groups.([]string); ok {
			return g
		}
	}
	return nil
}

// extractGroups extracts groups from JWT claims
// Supports multiple formats from different IdPs
func extractGroups(claims map[string]interface{}) []string {
	var groups []string

	// Try common group claim names
	groupClaimNames := []string{"groups", "roles", "group", "memberOf"}

	for _, name := range groupClaimNames {
		if val, ok := claims[name]; ok {
			switch v := val.(type) {
			case []interface{}:
				for _, g := range v {
					if s, ok := g.(string); ok {
						groups = append(groups, s)
					}
				}
				if len(groups) > 0 {
					return groups
				}
			case []string:
				return v
			case string:
				// Some IdPs send comma-separated groups
				if strings.Contains(v, ",") {
					parts := strings.Split(v, ",")
					for _, p := range parts {
						groups = append(groups, strings.TrimSpace(p))
					}
				} else {
					groups = append(groups, v)
				}
				if len(groups) > 0 {
					return groups
				}
			}
		}
	}

	// Try nested realm_access.roles (Keycloak style)
	if realmAccess, ok := claims["realm_access"].(map[string]interface{}); ok {
		if roles, ok := realmAccess["roles"].([]interface{}); ok {
			for _, r := range roles {
				if s, ok := r.(string); ok {
					groups = append(groups, s)
				}
			}
		}
	}

	return groups
}

// PermissionsHandler returns an endpoint handler that returns the current user's permissions
// Useful for the frontend to fetch permissions on load
func PermissionsHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		up := GetUserPermissions(c)
		if up == nil {
			c.JSON(http.StatusOK, gin.H{
				"groups":      []string{},
				"roles":       []string{},
				"permissions": []string{},
			})
			return
		}

		c.JSON(http.StatusOK, up)
	}
}

// CanHandler returns an endpoint handler that checks if user has a specific permission
// Usage: GET /api/v1/permissions/can?permission=origin:platforms:create
func CanHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		permission := c.Query("permission")
		if permission == "" {
			c.JSON(http.StatusBadRequest, gin.H{
				"error": "permission query parameter is required",
			})
			return
		}

		up := GetUserPermissions(c)
		if up == nil {
			c.JSON(http.StatusOK, gin.H{
				"permission": permission,
				"allowed":    false,
			})
			return
		}

		c.JSON(http.StatusOK, gin.H{
			"permission": permission,
			"allowed":    up.Can(permission),
		})
	}
}

// ToJSON returns the permissions as JSON (useful for embedding in responses)
func (up *UserPermissions) ToJSON() string {
	data, _ := json.Marshal(up)
	return string(data)
}
