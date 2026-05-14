package auth

import "context"

type Tenant struct {
	ID       string
	Tier     string // "oss" | "enterprise"
	Features map[string]bool
}

type FeatureGate interface {
	IsEnabled(ctx context.Context, feature string) bool
}

// NoopFeatureGate is the OSS default — all features enabled, no gating.
type NoopFeatureGate struct{}

func (NoopFeatureGate) IsEnabled(_ context.Context, _ string) bool { return true }
