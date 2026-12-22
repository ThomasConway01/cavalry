#!/bin/sh
# Written by Thomas Conway
#
# Installs Cavalry on Linux and macOS:
#
#     curl -fsSL https://cavalry.run/install.sh | sh
#
# It downloads the newest release from GitHub, compares it with the published
# checksum, and puts one file into ~/.local/bin. CAVALRY_BIN names another folder,
# CAVALRY_VERSION another release, such as v1.0.0.
set -eu

releases=https://github.com/ThomasConway01/cavalry/releases

fail() {
    echo "cavalry: $1" >&2
    exit 1
}

fetch() {
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$1" -o "$2"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$2" "$1"
    else
        fail "this needs curl or wget"
    fi || fail "could not download $1"
}

checksum() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1"
    else
        shasum -a 256 "$1"
    fi | cut -d ' ' -f 1
}

main() {
    case "$(uname -s) $(uname -m)" in
        "Linux x86_64") system=linux-x86_64 ;;
        "Linux aarch64" | "Linux arm64") system=linux-arm64 ;;
        "Darwin arm64") system=macos-arm64 ;;
        "Darwin x86_64") system=macos-x86_64 ;;
        *) fail "no build for $(uname -s) on $(uname -m), build it with cargo instead" ;;
    esac
    bin=${CAVALRY_BIN:-$HOME/.local/bin}
    file=cavalry-$system.tar.gz
    if [ -n "${CAVALRY_VERSION:-}" ]; then
        from=$releases/download/$CAVALRY_VERSION
    else
        from=$releases/latest/download
    fi

    folder=$(mktemp -d)
    trap 'rm -rf "$folder"' EXIT
    fetch "$from/$file" "$folder/$file"
    fetch "$from/SHA256SUMS" "$folder/SHA256SUMS"
    expected=$(grep " $file\$" "$folder/SHA256SUMS" | cut -d ' ' -f 1)
    actual=$(checksum "$folder/$file")
    if [ -z "$expected" ] || [ "$expected" != "$actual" ]; then
        fail "the download does not match its checksum, nothing was installed"
    fi

    tar -xzf "$folder/$file" -C "$folder" cavalry
    mkdir -p "$bin"
    install -m 755 "$folder/cavalry" "$bin/cavalry"
    echo "Installed $("$bin/cavalry" --version) in $bin"
    case ":$PATH:" in
        *":$bin:"*) echo "Try it: cavalry simulate" ;;
        *) echo "Add $bin to your PATH, then try it: cavalry simulate" ;;
    esac
}

# Everything is in a function, so a download that stops halfway does nothing.
main
