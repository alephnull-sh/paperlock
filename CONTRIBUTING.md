# Contributing to `paperlock`

## Core Invariants

Every change to `paperlock` must preserve four invariants:

1. **Read-only by construction.** Cloud and VCS collectors may only issue read-only API requests and never exchange OIDC tokens or mutate remote state.
2. **Hard evidence boundary.** Missing permissions (`401`/`403`), unreadable org templates, or unsupported policy constructs must resolve to `unverified`, never `verified` (`reviewed-gate`).
3. **Paper Locks vs. Broad Trusts.** Do not conflate intentionally wide dev/PR roles (`broad-trust`) with broken gates (`paper-lock` — where a cloud policy attempts to restrict to an environment, branch, tag, workflow, or custom property and GitHub silently defeats it).
4. **Bounded deterministic evaluation.** Policy compilers (AWS IAM, Entra FFIC, GCP CEL) must enforce strict input/cost bounds and produce concrete token witnesses for exposed findings.

## Local Validation

Before opening a pull request, run:

```sh
make validate
```

`make validate` runs `gofmt` verification, `go vet`, unit tests, race-detector tests, a `CGO_ENABLED=0` static build, and a clean `go mod tidy` check.
