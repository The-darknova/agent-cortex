# Testing and Repository Conventions

1. **Quality Gate**: Run `make check` (`go vet ./...`, `go test -race -count=1 ./...`, `CGO_ENABLED=0 go test -count=1 ./...`, and static `bin/cortex` build) before committing changes.
2. **Token Budgets**: Keep both `skills/SKILL.md` and `cortex index` output strictly under 200 tokens. `internal/cli/phase5_acceptance_test.go` enforces these budgets.
3. **Documentation Layout**: Keep `doc/{architecture,security,sync}.md` intact alongside `docs/{SPEC,ROADMAP}.md` and `docs/adr/`. Update the matching docs whenever behavior, schemas, or CLI contracts change.
4. **Style**: Never use em-dashes in prose, documentation, code comments, or commit messages. Use standard hyphens (`-`) or colons (`:`).
5. **Secrets Hygiene**: Never commit `.env`, `*.enc`, or `device_id` files. Keep `.env.example` synchronized with environment variables read by the binary.
