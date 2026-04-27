package auth

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/MicahParks/keyfunc/v2"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

// ProviderType defines the supported authentication providers
type ProviderType string

const (
	ProviderSupabase ProviderType = "supabase"
	ProviderAuthentik ProviderType = "authentik"
	ProviderKeycloak  ProviderType = "keycloak"
	ProviderAuth0     ProviderType = "auth0"
)

// Config holds the configuration for the authentication middleware
type Config struct {
	Enabled      bool         `json:"enabled" yaml:"enabled"`
	Provider     ProviderType `json:"provider" yaml:"provider"`
	
	// OpenID Connect / JWKS configs (Authentik, Keycloak, Auth0, Supabase w/ JWKS)
	JWKSURL      string       `json:"jwks_url" yaml:"jwks_url"`
	Issuer       string       `json:"issuer" yaml:"issuer"`
	Audience     string       `json:"audience" yaml:"audience"`
	
	// Legacy/Simple HMAC configs (Supabase w/ Shared Secret)
	HMACSecret   string       `json:"hmac_secret" yaml:"hmac_secret"`
	
	// Development settings
	SkipVerify   bool         `json:"skip_verify" yaml:"skip_verify"`
	
	// Paths to skip authentication (e.g., health checks, metrics)
	SkipPaths    []string     `json:"skip_paths" yaml:"skip_paths"`
}

// UserContext holds the authenticated user's details extracted from the token
type UserContext struct {
	UserID string                 `json:"user_id"`
	Email  string                 `json:"email"`
	Role   string                 `json:"role"`
	Claims map[string]interface{} `json:"claims"`
}

// Middleware creates a Gin middleware based on the provided configuration
func NewMiddleware(cfg Config) (gin.HandlerFunc, error) {
	if !cfg.Enabled {
		return func(c *gin.Context) {
			c.Next()
		}, nil
	}

	// Validate authentication configuration - fail closed if misconfigured
	if err := validateConfig(cfg); err != nil {
		return nil, err
	}

	var keyFunc jwt.Keyfunc

	if cfg.SkipVerify {
		keyFunc = func(token *jwt.Token) (interface{}, error) {
			return []byte(""), nil
		}
	} else if cfg.HMACSecret != "" {
		keyFunc = func(token *jwt.Token) (interface{}, error) {
			if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
				return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
			}
			return []byte(cfg.HMACSecret), nil
		}
	} else if cfg.JWKSURL != "" {
		jwks, err := keyfunc.Get(cfg.JWKSURL, keyfunc.Options{
			Ctx: context.Background(),
			RefreshInterval: time.Hour,
			RefreshRateLimit: time.Minute * 5,
		})
		if err != nil {
			return nil, fmt.Errorf("failed to initialize JWKS: %w", err)
		}
		keyFunc = jwks.Keyfunc
	} else {
		return nil, fmt.Errorf("invalid auth config: must provide either HMACSecret or JWKSURL")
	}

	return func(c *gin.Context) {
		// Skip authentication for specific paths (e.g., health checks)
		requestPath := c.Request.URL.Path
		for _, skipPath := range cfg.SkipPaths {
			// Support both exact match and prefix match (if ends with /)
			if strings.HasSuffix(skipPath, "/") {
				// Prefix match: /schemas/ matches /schemas/anything
				if strings.HasPrefix(requestPath, skipPath) {
					c.Next()
					return
				}
			} else {
				// Exact match: /health matches /health only
				if requestPath == skipPath {
					c.Next()
					return
				}
			}
		}
		
		authHeader := c.GetHeader("Authorization")
		// ?token= query param fallback for EventSource (SSE) clients that cannot set headers.
		if authHeader == "" {
			if qt := c.Query("token"); qt != "" {
				authHeader = "Bearer " + qt
			}
		}
		if authHeader == "" {
			c.AbortWithStatusJSON(401, gin.H{"error": "Authorization header required"})
			return
		}

		tokenString := strings.Replace(authHeader, "Bearer ", "", 1)

		var token *jwt.Token
		var err error

		if cfg.SkipVerify {
			token, _, err = new(jwt.Parser).ParseUnverified(tokenString, jwt.MapClaims{})
		} else {
			token, err = jwt.Parse(tokenString, keyFunc)
		}

		if err != nil {
			c.AbortWithStatusJSON(401, gin.H{"error": "Invalid token", "details": err.Error()})
			return
		}

		if !cfg.SkipVerify && !token.Valid {
			c.AbortWithStatusJSON(401, gin.H{"error": "Invalid token"})
			return
		}

		claims, ok := token.Claims.(jwt.MapClaims)
		if !ok {
			c.AbortWithStatusJSON(401, gin.H{"error": "Invalid token claims"})
			return
		}

		if cfg.Audience != "" {
			found := false
			if aud, err := claims.GetAudience(); err == nil {
				for _, a := range aud {
					if a == cfg.Audience {
						found = true
						break
					}
				}
			}
			if !found {
				if s, ok := claims["aud"].(string); ok && s == cfg.Audience {
					found = true
				}
			}
			if !found {
				c.AbortWithStatusJSON(401, gin.H{"error": "Invalid token audience"})
				return
			}
		}

		if cfg.Issuer != "" {
			if iss, err := claims.GetIssuer(); err == nil && iss != cfg.Issuer {
				c.AbortWithStatusJSON(401, gin.H{"error": "Invalid token issuer"})
				return
			}
		}

		userCtx := normalizeClaims(cfg.Provider, claims)
		c.Set("user_context", userCtx)
		c.Next()
	}, nil
}

func normalizeClaims(provider ProviderType, claims jwt.MapClaims) *UserContext {
	ctx := &UserContext{Claims: claims}
	
	if sub, ok := claims["sub"].(string); ok {
		ctx.UserID = sub
	}

	// Email normalizers
	if email, ok := claims["email"].(string); ok {
		ctx.Email = email
	} else if upn, ok := claims["preferred_username"].(string); ok {
		ctx.Email = upn
	}

	// Role normalizers
	switch provider {
	case ProviderSupabase:
		if r, ok := claims["role"].(string); ok {
			ctx.Role = r
		}
	case ProviderAuthentik, ProviderKeycloak:
		if realmAccess, ok := claims["realm_access"].(map[string]interface{}); ok {
			if roles, ok := realmAccess["roles"].([]interface{}); ok && len(roles) > 0 {
				ctx.Role = fmt.Sprintf("%v", roles[0])
			}
		}
	}
	if ctx.Role == "" {
		ctx.Role = "user"
	}

	return ctx
}

func GetUser(c *gin.Context) *UserContext {
	obj, exists := c.Get("user_context")
	if !exists {
		return nil
	}
	return obj.(*UserContext)
}

// validateConfig validates that all required authentication configuration is present
func validateConfig(cfg Config) error {
	if !cfg.Enabled {
		return nil
	}

	// Must have either JWKS or HMAC secret (unless skipping verification)
	if !cfg.SkipVerify && cfg.JWKSURL == "" && cfg.HMACSecret == "" {
		return fmt.Errorf("authentication is enabled but neither AUTH_JWKS_URL nor AUTH_HMAC_SECRET is configured")
	}

	// If using JWKS (most common for modern OIDC providers)
	if cfg.JWKSURL != "" {
		if cfg.Audience == "" {
			return fmt.Errorf("authentication is enabled with JWKS but AUTH_AUDIENCE is not configured")
		}
		if string(cfg.Provider) == "" {
			return fmt.Errorf("authentication is enabled but AUTH_PROVIDER is not configured")
		}
		// Issuer is optional for some providers but recommended
		if cfg.Issuer == "" {
			// Just a warning, don't fail
			fmt.Println("WARNING: AUTH_ISSUER is not configured. Token validation may be less secure.")
		}
	}

	return nil
}
