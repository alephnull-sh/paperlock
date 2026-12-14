package domain

import "testing"

func TestMatchGitHubRefPattern(t *testing.T) {
	t.Parallel()
	cases := []struct {
		pattern string
		ref     string
		want    bool
	}{
		{pattern: "*", ref: "main", want: true},
		{pattern: "*", ref: "release/v1/rc1", want: true},
		{pattern: "**", ref: "release/v1/rc1", want: true},
		{pattern: "release/*", ref: "release/v1", want: true},
		{pattern: "release/*", ref: "release/v1/rc1", want: false},
		{pattern: "release/**", ref: "release/v1/rc1", want: true},
		{pattern: "**/hotfix/*", ref: "hotfix/fix1", want: true},
		{pattern: "**/hotfix/*", ref: "team/a/hotfix/fix1", want: true},
		{pattern: "**/hotfix/*", ref: "team/a/hotfix/sub/fix1", want: false},
		{pattern: "v?.0", ref: "v1.0", want: true},
		{pattern: "v?.0", ref: "v/.0", want: false},
		{pattern: "v1.*", ref: "v1.2.3", want: true},
	}

	for _, tc := range cases {
		if got := MatchGitHubRefPattern(tc.pattern, tc.ref); got != tc.want {
			t.Errorf("MatchGitHubRefPattern(%q, %q) = %v, want %v", tc.pattern, tc.ref, got, tc.want)
		}
	}
}

func TestResolveBranchProtectionExcludesAndStacking(t *testing.T) {
	t.Parallel()
	gov := RepoGovernance{
		FullName: "acme/infra",
		BranchPatterns: []PatternRefProtection{
			{
				Pattern:  "release/**",
				Excludes: []string{"release/sandbox/**"},
				Protection: RefProtection{
					Protected:                   true,
					RequiresPullRequest:         true,
					RequiredApprovingReviews:    1,
					BlocksForcePushes:           true,
					AllowsUnreviewedWriteBypass: true,
					BypassReason:                "Automation App has always bypass on ruleset A",
				},
			},
			{
				Pattern:  "release/prod/**",
				Excludes: nil,
				Protection: RefProtection{
					Protected:                   true,
					RequiresPullRequest:         true,
					RequiredApprovingReviews:    2,
					BlocksForcePushes:           true,
					AllowsUnreviewedWriteBypass: false,
				},
			},
		},
	}

	// Excluded branch should resolve to missing protection.
	if ev := gov.ResolveBranchProtection("release/sandbox/test"); ev.State != StateMissing {
		t.Fatalf("expected excluded branch to be StateMissing, got %s", ev.State)
	}

	// Branch covered only by ruleset A inherits its write bypass.
	evStage := gov.ResolveBranchProtection("release/staging/v1")
	if !evStage.IsVerified() || evStage.Value.EnforcesIndependentReview() {
		t.Fatalf("expected release/staging/v1 to reflect bypass, got %+v", evStage)
	}

	// Branch covered by both ruleset A (with bypass) and ruleset B (strict 2-review no-bypass)
	// enforces independent review intersectionally because GitHub blocks pushes failing ruleset B.
	evProd := gov.ResolveBranchProtection("release/prod/v1")
	if !evProd.IsVerified() || !evProd.Value.EnforcesIndependentReview() {
		t.Fatalf("expected stacked rulesets on release/prod/v1 to enforce review, got %+v", evProd)
	}
}

func TestResolveBranchProtectionUnverifiedFailClosed(t *testing.T) {
	t.Parallel()
	gov := RepoGovernance{
		FullName: "acme/infra",
		BranchPatterns: []PatternRefProtection{
			{
				Pattern:          "main",
				Unverified:       true,
				UnverifiedReason: "bypass_actors omitted due to missing Administration: read",
				Protection: RefProtection{
					Protected:                true,
					RequiresPullRequest:      true,
					RequiredApprovingReviews: 1,
				},
			},
		},
	}
	ev := gov.ResolveBranchProtection("main")
	if ev.State != StateUnverified {
		t.Fatalf("expected StateUnverified when bypass_actors omitted, got %s", ev.State)
	}
}
