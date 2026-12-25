#!/bin/sh
# Installs one benchmark project's Linux build tools in the WSL distribution.
# Run as root from the repository root on a disposable runner.
# usage: provision-wsl-build.sh PROJECT SCONS_VERSION ZSTANDARD_VERSION
set -eu
project=$1
scons_version=$2
zstandard_version=$3

export DEBIAN_FRONTEND=noninteractive
install_packages() {
    apt-get update
    apt-get install --yes --no-install-recommends ca-certificates git "$@"
}

case $project in
ext4win)
    install_packages gcc libc6-dev rustup
    # The first Cargo call installs the toolchain and targets named by rust-toolchain.toml.
    cargo -Vv
    rustup target list --installed | grep -x x86_64-unknown-linux-musl
    ;;
ripgrep | nushell)
    # The benchmark installs the Rust release that it measures with.
    install_packages gcc g++ libc6-dev make pkg-config rustup
    ;;
godot)
    install_packages g++ libc6-dev libwayland-bin pkg-config python3-venv
    python3 -m venv /opt/scons
    /opt/scons/bin/pip install "scons==$scons_version" \
        "zstandard==$zstandard_version; python_version < '3.14'"
    ln -s /opt/scons/bin/scons /usr/local/bin/scons
    ;;
*)
    echo "unknown benchmark project: $project" >&2
    exit 2
    ;;
esac
