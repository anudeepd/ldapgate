# Releasing LDAPGate

1. Bump `version` in `crates/ldapgate/Cargo.toml`.
2. Run the checks:

   ```bash
   cargo fmt --all --check
   cargo clippy --all-targets -- -D warnings
   cargo test --all-targets
   cargo doc --no-deps
   cargo publish --dry-run -p ldapgate
   ```

3. Commit the version bump and tag it, for example `rust-v0.1.0`.
4. Publish to crates.io:

   ```bash
   cargo publish -p ldapgate
   ```

   Use a crates.io API token in `CARGO_REGISTRY_TOKEN` or run `cargo login`
   first. The package metadata points at this repository and docs.rs.
