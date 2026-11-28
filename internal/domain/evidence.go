package domain

// EvidenceState distinguishes confirmed control-plane facts from missing API
// visibility (e.g. HTTP 403 missing Administration:read) and confirmed 404s.
type EvidenceState string

const (
	StateVerified   EvidenceState = "verified"
	StateUnverified EvidenceState = "unverified"
	StateMissing    EvidenceState = "missing"
)

// Evidence wraps a control-plane datum so callers cannot accidentally treat an
// unreadable API resource as an empty or safe configuration.
type Evidence[T any] struct {
	State  EvidenceState `json:"state"`
	Value  T             `json:"value,omitempty"`
	Reason string        `json:"reason,omitempty"`
	Source string        `json:"source,omitempty"`
}

// Verified constructs a verified Evidence wrapper.
func Verified[T any](val T) Evidence[T] {
	return Evidence[T]{State: StateVerified, Value: val}
}

// VerifiedFrom constructs a verified Evidence wrapper with provenance (e.g. "rulesets", "branch_protection").
func VerifiedFrom[T any](val T, source string) Evidence[T] {
	return Evidence[T]{State: StateVerified, Value: val, Source: source}
}

// Unverified constructs an Evidence wrapper indicating visibility or parser limits.
func Unverified[T any](reason string) Evidence[T] {
	return Evidence[T]{State: StateUnverified, Reason: reason}
}

// Missing constructs an Evidence wrapper indicating a confirmed non-existent resource (HTTP 404).
func Missing[T any](reason string) Evidence[T] {
	return Evidence[T]{State: StateMissing, Reason: reason}
}

func (e Evidence[T]) IsVerified() bool   { return e.State == StateVerified }
func (e Evidence[T]) IsUnverified() bool { return e.State == StateUnverified }
func (e Evidence[T]) IsMissing() bool    { return e.State == StateMissing }
