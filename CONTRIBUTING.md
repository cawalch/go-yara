# Contributing to go-yara

Use the Go version in [go.mod](go.mod) or later. Run commands from the
repository root. Start with `make test` or a focused package test such as
`go test ./compiler`. Use `make help` to list targets.

## Local checks

Install the tools used by [CI](.github/workflows/ci.yml) and put the Go
binary directory on your `PATH`.

```sh
go install golang.org/x/tools/cmd/goimports@v0.52.0
go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0
make check
```

`make check` checks formatting and module files, then runs vet, the project
analyzers, lint, govulncheck, and Go tests. Use `make fmt` to update formatting
and `make tidy` to update module files. Review the diff before committing.

| Change | Additional checks |
| --- | --- |
| Scanner state or concurrency | `make test-race` |
| Rule compatibility | Put the [pinned YARA CLI](tests/integration/oracle-version.txt) first on `PATH`. Check `yara --version` and run `make test-all`. Differential tests can skip when the pinned CLI is unavailable. |
| Performance | Run `make bench-scan` or compare with `make perf-gate BASE=origin/main`. Record the baseline, toolchain, workload, and results. |
| Documentation or examples | Follow the [site checks](site/README.md#local-checks) for the working tree and stable release. |

## Pull requests

Explain the change and list the checks you ran, including skips. For a behavior
change, include a regression test and update the [changelog](CHANGELOG.md).
Use the [documentation impact table](site/README.md#preventing-drift) to identify
affected guides. Keep published examples compatible with the stable release.
