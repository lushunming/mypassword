#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")"

case "$(uname -s)" in
  Darwin) DEFAULT_FORMATS="app,dmg" ;;
  *) DEFAULT_FORMATS="deb,appimage" ;;
esac

FORMATS="${1:-$DEFAULT_FORMATS}"

if ! command -v cargo-packager >/dev/null 2>&1; then
  echo "Installing cargo-packager ..."
  cargo install cargo-packager --locked
fi

echo "Running tests ..."
cargo test

mkdir -p dist
echo "Packaging formats: $FORMATS"
cargo packager --release -p mypassword --formats "$FORMATS" --out-dir dist

cp ../LICENSE dist/LICENSE
[ -f THIRD-PARTY-LICENSES.md ] && cp THIRD-PARTY-LICENSES.md dist/
echo "Packages:"
ls -lh dist
