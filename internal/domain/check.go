package domain

import "time"

const CheckSchemaV1 = "paperlock.check.v1"

type CheckStatus string

const (
	CheckOK       CheckStatus = "ok"
	CheckDegraded CheckStatus = "degraded"
	CheckFailed   CheckStatus = "failed"
)

type SurfaceCheck struct {
	Surface string      `json:"surface"`
	Status  CheckStatus `json:"status"`
	Detail  string      `json:"detail"`
}

type ProviderCheck struct {
	Provider string         `json:"provider"`
	Identity string         `json:"identity,omitempty"`
	Status   CheckStatus    `json:"status"`
	Surfaces []SurfaceCheck `json:"surfaces"`
}

// CheckReport summarizes `paperlock check` preflight reachability and provable
// verification tiers across configured cloud and VCS control planes.
type CheckReport struct {
	SchemaVersion string          `json:"schema_version"`
	CheckedAt     time.Time       `json:"checked_at"`
	Providers     []ProviderCheck `json:"providers"`
	ExitCode      int             `json:"exit_code"`
}
