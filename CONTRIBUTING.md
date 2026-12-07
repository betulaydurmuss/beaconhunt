# Contributing

1. Use Go 1.25 and only the standard library.
2. Run `make test lint` before opening a pull request.
3. Every package under `internal/` keeps its tests next to it.
4. A change to scoring needs a test in `internal/beacon` and must keep
   `internal/demo` green: every scripted implant found, browsing below medium.
5. New log formats go in `internal/connlog` with a sample line in its tests.
6. Sample logs and tests use RFC 5737 documentation addresses
   (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and RFC 2606 example
   domains, never real ones.
7. Commit messages follow Conventional Commits (`feat(beacon): ...`).
