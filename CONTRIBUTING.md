# Contributing

Run the full check suite before opening a pull request:

```sh
make validate
```

`make validate` checks `gofmt`, `go vet`, unit tests, `-race` tests, `CGO_ENABLED=0` cross-builds, and `go mod tidy`.

A few rules we keep across the codebase:

- Collectors only make read-only API calls and never mint or exchange OIDC tokens.
- Missing visibility (`401`/`403`, omitted ruleset `bypass_actors`, uncomputed Terraform `after_unknown` values, or unsupported policy operators) must report `unverified` (`exit 2`), never `verified` (`exit 0`).
- Keep broken gates (`paper-lock`) distinct from intentionally wide read-only CI roles (`broad-trust`), so CI runs do not drown in false positives on `terraform plan` roles.
- Enforce explicit size and DNF branch limits on untrusted IAM, FFIC, and CEL inputs.
