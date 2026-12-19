# Contributing to Nezia Helper

Thank you for your interest in contributing to **Nezia Helper**!

## Development Requirements

- Go `1.27+`
- `golangci-lint` v2
- `go-task` (optional, see `Taskfile.yml`)

## Engineering Standards

1. Keep every non-test `.go` file **<= 250 lines**.
2. Never persist SSH credentials or private keys to disk or log them.
3. Validate all user-supplied flags with strict whitelists before constructing remote SSH commands.
4. Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, `chore:`).
5. Run quality gates before opening a Pull Request:

```bash
golangci-lint run ./...
go test -race -cover ./...
```

## License

By contributing, you agree that your contributions will be licensed under the [GNU AGPL-3.0-only](LICENSE).
