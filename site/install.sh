#!/bin/sh
# Written by Thomas Conway
#
# Installs Cavalry on Linux and macOS:
#
#     curl -fsSL https://cavalry.run/install.sh | sh
#
# It downloads the newest release from GitHub, compares it with the published
# checksum, puts one file into ~/.local/bin, and adds that folder to your PATH.
# CAVALRY_BIN names another folder, and then your PATH stays as it is.
# CAVALRY_VERSION names another release, such as v1.0.0.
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

# Prints the file that the shell of this user reads when it starts.
startup_file() {
    case "${SHELL:-}" in
        */zsh) echo "${ZDOTDIR:-$HOME}/.zshrc" ;;
        */fish) echo "${XDG_CONFIG_HOME:-$HOME/.config}/fish/config.fish" ;;
        */bash)
            if [ "$(uname -s)" != Darwin ]; then
                echo "$HOME/.bashrc"
                return
            fi
            # A terminal on macOS reads only the first of these that exists.
            for name in .bash_profile .bash_login .profile; do
                if [ -e "$HOME/$name" ]; then
                    echo "$HOME/$name"
                    return
                fi
            done
            echo "$HOME/.bash_profile"
            ;;
    esac
}

# Adds a line to a file, unless it is there already.
add_line() {
    if grep -qsxF "$2" "$1"; then return; fi
    { mkdir -p "$(dirname "$1")" && printf '\n# Added by the installer of Cavalry\n%s\n' "$2" >>"$1"; } 2>/dev/null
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
        *":$bin:"*)
            echo "Try it: cavalry simulate"
            return
            ;;
    esac
    if [ -n "${CAVALRY_BIN:-}" ]; then
        echo "Add $bin to your PATH, then try it: cavalry simulate"
        return
    fi

    # The shell fills in the variables later, not this script.
    # shellcheck disable=SC2016
    case "${SHELL:-}" in
        */fish) line='fish_add_path --path --append "$HOME/.local/bin"' ;;
        *) line='export PATH="$PATH:$HOME/.local/bin"' ;;
    esac
    startup=$(startup_file)
    if [ -n "$startup" ] && add_line "$startup" "$line"; then
        echo "Added that folder to your PATH in $startup"
        echo "New terminals know it. For this one, run:"
    else
        echo "That folder is not in your PATH yet. Run this, and add it to the startup file of your shell:"
    fi
    echo
    echo "    $line"
    echo
    echo "Then try it: cavalry simulate"
}

# Everything is in a function, so a download that stops halfway does nothing.
main
