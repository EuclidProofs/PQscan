#!/bin/sh
# Install a prebuilt pqscan binary. No Rust needed.
#
#   curl -fsSL https://raw.githubusercontent.com/EuclidProofs/PQscan/main/install.sh | sh
#
# PQSCAN_VERSION      a release tag such as v0.3.1 (default: the latest release)
# PQSCAN_INSTALL_DIR  where to put the binary (default: ~/.local/bin)
set -eu

repo="EuclidProofs/PQscan"
version="${PQSCAN_VERSION:-latest}"
dir="${PQSCAN_INSTALL_DIR:-$HOME/.local/bin}"

os=$(uname -s)
arch=$(uname -m)
case "$os/$arch" in
  Linux/x86_64 | Linux/amd64) target=x86_64-unknown-linux-musl ;;
  Linux/aarch64 | Linux/arm64) target=aarch64-unknown-linux-musl ;;
  Darwin/arm64 | Darwin/aarch64) target=aarch64-apple-darwin ;;
  Darwin/x86_64) target=x86_64-apple-darwin ;;
  *)
    echo "pqscan: no prebuilt binary for $os $arch." >&2
    echo "On Windows, download the .zip from https://github.com/$repo/releases" >&2
    echo "Elsewhere: cargo install --git https://github.com/$repo" >&2
    exit 1
    ;;
esac

if [ "$version" = latest ]; then
  base="https://github.com/$repo/releases/latest/download"
else
  base="https://github.com/$repo/releases/download/$version"
fi
name="pqscan-$target"
archive="$name.tar.gz"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

echo "pqscan: downloading $archive ($version)"
curl -fsSL --retry 3 -o "$tmp/$archive" "$base/$archive"
curl -fsSL --retry 3 -o "$tmp/$archive.sha256" "$base/$archive.sha256"

# Refuse to install anything that does not match its published checksum.
(
  cd "$tmp"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c "$archive.sha256" >/dev/null
  else
    shasum -a 256 -c "$archive.sha256" >/dev/null
  fi
) || {
  echo "pqscan: checksum mismatch, not installing" >&2
  exit 1
}

tar -xzf "$tmp/$archive" -C "$tmp"
mkdir -p "$dir"
cp "$tmp/$name/pqscan" "$dir/pqscan"
chmod 755 "$dir/pqscan"

echo "pqscan: installed $("$dir/pqscan" --version) to $dir/pqscan"
case ":$PATH:" in
  *":$dir:"*) ;;
  *) echo "pqscan: $dir is not on your PATH. Add it, or run $dir/pqscan directly." ;;
esac
