# Contributing

Thanks for taking a look. Bug reports and small focused pull requests are welcome.

## Build and test

```bash
make build        # cargo build --release
make test         # unit, fixture, e2e and comparison tests
make e2e          # end-to-end tests on sockets they open on loopback
make compare      # black-box diff against iproute2's ss (if installed)
make check        # everything CI runs
```

The tests open their own sockets on loopback and need no root and no
network. The fixture tests decode sock_diag replies captured in
`tests/fixtures/`. The comparison tests are skipped when `ss` is not
installed.

You can also run the tools directly:

```bash
cargo run -- -tlnp
cargo run --example sockets /tmp     # opens test sockets, prints their ports
```

## Code style

Run these before opening a pull request:

```bash
cargo fmt
cargo clippy --all-targets -- -D warnings
```

Keep pull requests small and focused on one change. Update CHANGELOG.md when the
change is user-facing.

## Clean-room rule

ss-rs is written from ss's man page, its help and its observed output, and
from the kernel's sock_diag UAPI headers. Do not copy or translate code from
iproute2. The comparison script runs both programs on the same sockets and
diffs the output; it never reads iproute2's source.

## Releases

1. Bump `version` in `Cargo.toml` and add a section to `CHANGELOG.md`.
2. Commit.
3. Tag `vX.Y.Z` (matching the Cargo.toml version) and push the tag.
4. Start the release: `gh workflow run release.yml --ref vX.Y.Z`

The release workflow builds the `.deb`, `.rpm` and a
static tarball and attaches them to a GitHub Release.

## Code of conduct

This project follows the [Code of Conduct](CODE_OF_CONDUCT.md).
