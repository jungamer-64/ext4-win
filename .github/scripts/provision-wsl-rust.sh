#!/bin/sh
# Installs the C linker and the repository's pinned Rust toolchain in the WSL distribution.
# Run as root from the repository root on a disposable runner.
set -eu

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install --yes --no-install-recommends ca-certificates gcc git libc6-dev rustup
# The first Cargo call installs the toolchain and targets named by rust-toolchain.toml.
cargo -Vv
rustup target list --installed | grep -x x86_64-unknown-linux-musl
