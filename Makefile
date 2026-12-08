SHELL := /bin/bash

.PHONY: fmt lint test doc package-check

fmt:
	cargo fmt --all

lint:
	cargo fmt --all -- --check
	RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets --all-features -- -D warnings
	RUSTFLAGS="-D warnings" cargo clippy --workspace --no-default-features --all-targets -- -D warnings

test:
	cargo test --workspace --all-features
	cargo test --workspace --no-default-features --lib

doc:
	RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace --all-features
	RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace --no-default-features

package-check:
	cargo package --list -p ldapgate --allow-dirty
