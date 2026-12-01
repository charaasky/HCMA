#!/bin/sh
# build_ngspice.sh — rebuilds ngspice WITHOUT GUI/X/audio/readline (Fable ruling, option B).
#
# Produces a minimal batch-mode binary (-b), with dependencies limited to
# libm/libstdc++/libgcc/libc (vs ~30 X11/audio/readline libraries of the GUI binary).
#
# Fable ruling (fable_gvisor_positiva_fable.md): "B is correct. ngspice builds in
# minutes. The toolchain stays in a build stage and never enters the runtime image.
# Pin the tarball by hash."
#
# Usage:
#   sh build_ngspice.sh          # downloads, builds and installs in ./artifacts/ngspice
#
# Result: ./artifacts/ngspice/usr/bin/ngspice  (minimal binary, not tracked by git)
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
OUT="$HERE/artifacts/ngspice"
VERSION="47"
TARBALL="ngspice-${VERSION}.tar.gz"
# Pinned SHA-256 of the official ngspice-47 SourceForge tarball. Verified on 2026-11-15.
HASH="894e649651f1838a14095e5a5439e7d3aa63e87ede14d283173fda4fcdef675f"
URL="https://sourceforge.net/projects/ngspice/files/ng-spice-rework/${VERSION}/${TARBALL}/download"
WORK="/tmp/ngspice-build"

echo "==> Preparing working directory $WORK ..."
rm -rf "$WORK"
mkdir -p "$WORK"

echo "==> Downloading $TARBALL ..."
wget -q "$URL" -O "$WORK/$TARBALL"

echo "==> Checking SHA-256 hash ..."
echo "$HASH  $WORK/$TARBALL" | sha256sum -c -

echo "==> Extracting ..."
tar xzf "$WORK/$TARBALL" -C "$WORK"
SRC="$WORK/ngspice-${VERSION}"

echo "==> Configuring (without X, readline or openmp; KLU enabled) ..."
cd "$SRC"
./configure \
  --without-x \
  --with-readline=no \
  --disable-openmp \
  --prefix="$OUT" 2>&1 | tail -3

echo "==> Building with $([ -n "${NPROC:-}" ] && echo "$NPROC" || nproc) cores ..."
make -j"$([ -n "${NPROC:-}" ] && echo "$NPROC" || nproc)" 2>&1 | tail -3

echo "==> Installing in $OUT ..."
make install-strip 2>&1 | tail -3

echo "==> Checking final binary dependencies (should only be libm/libstdc++/libgcc/libc):"
ldd "$OUT/bin/ngspice" 2>&1 | grep -iE 'X11|Xaw|sndfile|readline|FLAC|vorbis|mpg123|fontconfig|freetype' \
  && echo "  ⚠️  Unexpected GUI/audio dependencies found" \
  || echo "  ✅ no GUI/audio dependencies (minimal build)"

echo "==> Smoke test (.op analysis):"
printf 'RC test\nV1 n1 0 DC 1\nR1 n1 n2 1000\nC1 n2 0 1u\n.op\n.end\n' > /tmp/ngspice_smoke.cir
"$OUT/bin/ngspice" -b /tmp/ngspice_smoke.cir 2>&1 | grep -iE 'done|error' | tail -2

echo "==> minimal ngspice ready in $OUT"
