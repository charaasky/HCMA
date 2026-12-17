#!/bin/sh
# build_rootfs_lean.sh — minimal rootfs.ext4 for the LEAN tool microVM.
# SPDX-License-Identifier: Apache-2.0
#
# Build a Debian rootfs (mmdebstrap minbase) with:
#   python3 + busybox-static   -> one-shot guest runtime + minimal tools
#   elan + Lean (PINNED)       -> the toolchain at a FIXED version (never 'latest')
#   monitor_ipc.py + tool_guest.py -> the guest payload (vsock + one task)
#   /init                      -> PID 1 (mounts pseudo-fs, runs tool_guest.py, powers off)
#
# Requirements: mmdebstrap, e2fsprogs (mkfs.ext4), mount (loop), curl, chroot.
# The Lean version is PINNED (HCMA_LEAN_VERSION, default v4.36.0 = spec/lean/lean-toolchain).
#
# Usage:
#   sudo sh build_rootfs_lean.sh                 # rootfs-lean.ext4 in ./
#   HCMA_LEAN_VERSION=v4.36.0 HCMA_ROOTFS_SIZE_MB=4096 sudo sh build_rootfs_lean.sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
  echo "Re-running with sudo (root is required for mmdebstrap + mount + chroot)..."
  exec sudo sh "$0" "$@"
fi

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOTFS="$HERE/rootfs-lean"
IMG="$HERE/rootfs-lean.ext4"
SUITE="${HCMA_DEBIAN_SUITE:-trixie}"
# El toolchain de Lean 4 trae LLVM/Clang embebido (libLLVM.so, lib/clang, libc++): ~1.5-2 GB
# descomprimidos. 4 GB deja margen sobre el rootfs base (debian minbase + python3 + git) y la
# reserva de ext4 (~5%).
SIZE_MB="${HCMA_ROOTFS_SIZE_MB:-4096}"
SCRIPTS="$HERE/../scripts"

# PINNED (no 'latest'): debe coincidir con spec/lean/lean-toolchain.
LEAN_VERSION="${HCMA_LEAN_VERSION:-v4.36.0}"
TOOLCHAIN="leanprover/lean4:${LEAN_VERSION}"
ELAN_HOME="/usr/local/elan"
ELAN_INIT_URL="https://raw.githubusercontent.com/leanprover/elan/master/elan-init.sh"

# Reproducibilidad: mtimes deterministas (SOURCE_DATE_EPOCH, default epoch) para mmdebstrap/chroot,
# así dos builds dan el mismo .ext4 (bit a bit). Fijar explícito para firmar la imagen.
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-0}"

# UUID determinista del .ext4 (NO aleatorio). mke2fs genera UUID + hash_seed de directorios
# aleatorios por defecto; sin -U/-E hash_seed el .ext4 NO es bit-reproducible (dos builds dan
# sha256 distintos aunque el contenido sea idéntico). Fijado => LEAN_IMAGE_SHA256 es re-pineable.
# Cambiar este valor cambia el hash de la imagen => hay que actualizar LEAN_IMAGE_SHA256.
LEAN_IMAGE_UUID="${HCMA_LEAN_IMAGE_UUID:-00000000-0000-0000-0000-000000000001}"

command -v mmdebstrap >/dev/null 2>&1 || { echo "  missing mmdebstrap" >&2; exit 1; }
command -v mkfs.ext4 >/dev/null 2>&1 || { echo "  missing mkfs.ext4 (e2fsprogs)" >&2; exit 1; }
command -v curl >/dev/null 2>&1 || { echo "  missing curl" >&2; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "  missing gcc (side-channel probe)" >&2; exit 1; }

echo "==> building Debian rootfs ($SUITE) with python3 + busybox-static + elan deps ..."
rm -rf "$ROOTFS"
mkdir -p "$ROOTFS"
mmdebstrap --variant=minbase --arch="$(dpkg --print-architecture)" \
  --include="python3,busybox-static,curl,ca-certificates,git" "$SUITE" "$ROOTFS"

echo "==> installing elan + Lean $LEAN_VERSION (pinned, no 'latest') ..."
# elan (Rust) needs /proc/self/exe; curl needs DNS (/etc/resolv.conf). Bind-mount the pseudo-fs
# into the chroot for the install + offline sanity, and ALWAYS clean up (trap) even on failure.
mkdir -p "$ROOTFS/proc" "$ROOTFS/sys" "$ROOTFS/dev" "$ROOTFS/etc"
mount -t proc proc "$ROOTFS/proc"
mount -t sysfs sysfs "$ROOTFS/sys" 2>/dev/null || true
mount --bind /dev "$ROOTFS/dev" 2>/dev/null || true
cp -L /etc/resolv.conf "$ROOTFS/etc/resolv.conf" 2>/dev/null || true
_cleanup_chroot() {
  # umount normal; si falla (un elan/curl colgado con fd abierto), umount -l (lazy) como fallback
  # para no dejar montajes fantasma colgando de una corrida anterior.
  for m in "$ROOTFS/dev" "$ROOTFS/sys" "$ROOTFS/proc"; do
    umount "$m" 2>/dev/null || umount -l "$m" 2>/dev/null || true
  done
  rm -f "$ROOTFS/etc/resolv.conf"
}
trap _cleanup_chroot EXIT

# Caché de build (OPT-IN, dev only): HCMA_BUILD_CACHE=1. El build de release NUNCA la usa
# (default: red = camino canónico y reproducible). Si se usa, verifica el toolchain del host
# contra HCMA_LEAN_TOOLCHAIN_SHA256 = hash del ÁRBOL COMPLETO (no solo el binario elan).
_tree_sha256() {
  # hash determinista de un árbol: sha256( lista ordenada de "<sha256>  <ruta_relativa>" ).
  (cd "$1" && find . -type f -print | sort | xargs sha256sum) | sha256sum | cut -d' ' -f1
}
# Resolver el home del usuario REAL bajo sudo (SUDO_USER), no el de root. El cache del
# toolchain vive en ~/.elan del usuario que invocó sudo. Defensivo: si SUDO_USER no está
# seteado (root directo, p. ej. contenedor) o getent no lo resuelve, se usa $HOME
# (=/root/.elan) explícitamente; el cache fallará a red con mensaje legible (abajo).
if [ "$(id -u)" = "0" ] && [ -n "${SUDO_USER:-}" ]; then
  _sudo_home="$(getent passwd "$SUDO_USER" 2>/dev/null | cut -d: -f6)"
  HOST_ELAN="${_sudo_home:-$HOME}/.elan"
else
  HOST_ELAN="$HOME/.elan"
fi
TOOLCHAIN_DIR="leanprover--lean4---${LEAN_VERSION}"   # leanprover/lean4:v4.36.0 -> dir name

# Guard de release: la caché NO es reproducible, así que no puede usarse en un build de release.
if [ "${HCMA_BUILD_CACHE:-0}" = "1" ] && [ "${HCMA_RELEASE:-0}" = "1" ]; then
  echo "  ERROR: HCMA_BUILD_CACHE=1 no está permitido con HCMA_RELEASE=1 (caché no reproducible)" >&2
  exit 1
fi

USE_CACHE=0
if [ "${HCMA_BUILD_CACHE:-0}" = "1" ]; then
  if [ -d "$HOST_ELAN/toolchains/$TOOLCHAIN_DIR" ] && [ -x "$HOST_ELAN/bin/elan" ]; then
    # 1) verificación de INTEGRIDAD primero (hash del árbol). Sin hash fijado, la caché queda
    #    NO verificada (solo dev); no se firma una imagen así (el guard de release lo impide).
    if [ -n "${HCMA_LEAN_TOOLCHAIN_SHA256:-}" ]; then
      actual=$(_tree_sha256 "$HOST_ELAN/toolchains/$TOOLCHAIN_DIR")
      if [ "$actual" != "$HCMA_LEAN_TOOLCHAIN_SHA256" ]; then
        echo "  ERROR: hash del toolchain no matchea HCMA_LEAN_TOOLCHAIN_SHA256" >&2
        echo "    esperado: $HCMA_LEAN_TOOLCHAIN_SHA256" >&2
        echo "    actual:   $actual" >&2
        exit 1
      fi
    else
      echo "  (aviso: caché SIN HCMA_LEAN_TOOLCHAIN_SHA256 — NO verificada, solo dev)"
    fi
    USE_CACHE=1
    # 2) sanity (débil, NO es seguridad: la imprime el propio binario). Va DESPUÉS del hash.
    # ELAN_HOME explícito: bajo sudo $HOME=/root, y el shim `lean` (=elan) resolvería /root/.elan
    # en vez del home real del usuario (mismo bug que HOST_ELAN) -> versión vacía.
    ver=$(ELAN_HOME="$HOST_ELAN" "$HOST_ELAN/bin/lean" --version 2>/dev/null | head -1 || true)
    case "$ver" in
      *"${LEAN_VERSION#v}"*) ;;
      *) echo "  ERROR: $HOST_ELAN/bin/lean no reporta ${LEAN_VERSION} ($ver)" >&2; exit 1 ;;
    esac
  else
    echo "  (HCMA_BUILD_CACHE=1: sin toolchain en $HOST_ELAN [SUDO_USER=${SUDO_USER:-<root-directo>}]; uso red)"
  fi
fi

if [ "$USE_CACHE" = "1" ]; then
  echo "  (caché: copiando elan + toolchain $LEAN_VERSION desde $HOST_ELAN)"
  mkdir -p "$ROOTFS$ELAN_HOME/toolchains" "$ROOTFS$ELAN_HOME/bin"
  cp -a "$HOST_ELAN/toolchains/$TOOLCHAIN_DIR" "$ROOTFS$ELAN_HOME/toolchains/"
  cp -a "$HOST_ELAN/bin/." "$ROOTFS$ELAN_HOME/bin/"
  # El binario de elan (copiado del host) exige la clave `version` (schema) en settings.toml.
  # Copiamos el settings.toml del host (trae version + overrides correctos) forzando solo el
  # default_toolchain al toolchain pineado (el default del host puede haber drift).
  {
    printf 'default_toolchain = "%s"\n' "$TOOLCHAIN"
    grep -v '^default_toolchain' "$HOST_ELAN/settings.toml" 2>/dev/null || true
  } > "$ROOTFS$ELAN_HOME/settings.toml"
else
  # elan resuelve su home con ELAN_HOME; si no lo honra, cae a $HOME/.elan (/root/.elan).
  # Instalamos el BINARIO sin --default-toolchain (ese flag solo escribe settings.toml, no
  # descarga el toolchain, y ademas pierde ELAN_HOME en el paso). Luego instalamos el
  # toolchain + default EXPLICITAMENTE, reubicando a $ELAN_HOME si elan cayo al home por defecto.
  chroot "$ROOTFS" /bin/sh -c "
    set -eu
    export ELAN_HOME='$ELAN_HOME'
    export HOME=/root
    curl -sSf '$ELAN_INIT_URL' | sh -s -- -y --no-modify-path --default-toolchain none
    if [ ! -x '$ELAN_HOME/bin/elan' ] && [ -x /root/.elan/bin/elan ]; then
      mkdir -p '$ELAN_HOME'
      cp -a /root/.elan/. '$ELAN_HOME/'
    fi
    mkdir -p '$ELAN_HOME/toolchains'
    '$ELAN_HOME/bin/elan' toolchain install '$TOOLCHAIN'
    '$ELAN_HOME/bin/elan' default '$TOOLCHAIN'
  "
fi
# sanity: the pinned toolchain is present and `lean --version` matches (runs with /proc mounted).
# elan resuelve su home con ELAN_HOME (o $HOME/.elan): lo exportamos para que `lean` encuentre
# el toolchain en $ELAN_HOME y no en /root/.elan.
chroot "$ROOTFS" /bin/sh -c "export ELAN_HOME='$ELAN_HOME'; '$ELAN_HOME/bin/lean' --version"
# fixed-path shim so tool_guest.py (and the host) can find lean deterministically.
ln -sf "$ELAN_HOME/bin/lean" "$ROOTFS/usr/local/bin/lean"

echo "==> offline sanity: lean typechecks offline (no network) + detects 'sorry' ..."
# The final VM has NO network: the pinned toolchain must be FULLY resolved inside the rootfs.
# If `elan` needs to touch the network on first use, this step fails and the image must be fixed.
mkdir -p "$ROOTFS/tmp"
cat > "$ROOTFS/tmp/_lean_ok.lean" <<'EOF'
theorem t_ok : True := by trivial
EOF
cat > "$ROOTFS/tmp/_lean_sorry.lean" <<'EOF'
theorem t_sorry : True := by sorry
EOF
chroot "$ROOTFS" /bin/sh -c "
  set -eu
  export ELAN_HOME='$ELAN_HOME'
  /usr/local/bin/lean /tmp/_lean_ok.lean
  echo '  lean trivial theorem: OK (exit 0)'
  /usr/local/bin/lean /tmp/_lean_sorry.lean 2>&1 | grep -qi 'sorry' && echo '  sorry detected offline: OK'
"
rm -f "$ROOTFS/tmp/_lean_ok.lean" "$ROOTFS/tmp/_lean_sorry.lean"

_cleanup_chroot
trap - EXIT

echo "==> creating non-root tool user (uid/gid 1000) ..."
mkdir -p "$ROOTFS/home/hcma-tool"
grep -q '^hcma-tool:' "$ROOTFS/etc/passwd" 2>/dev/null || \
  echo "hcma-tool:x:1000:1000:HCMA tool:/home/hcma-tool:/bin/sh" >> "$ROOTFS/etc/passwd"
grep -q '^hcma-tool:' "$ROOTFS/etc/group" 2>/dev/null || \
  echo "hcma-tool:x:1000:" >> "$ROOTFS/etc/group"
chown -R 1000:1000 "$ROOTFS/home/hcma-tool"

echo "==> installing tool guest payload + init ..."
mkdir -p "$ROOTFS/usr/local/lib/hcma_tool"
cp "$SCRIPTS/monitor_ipc.py"  "$ROOTFS/usr/local/lib/hcma_tool/"
cp "$SCRIPTS/tool_guest.py"   "$ROOTFS/usr/local/lib/hcma_tool/"
cp "$HERE/tool_guest_init"     "$ROOTFS/init"
chmod 755 "$ROOTFS/init" "$ROOTFS/usr/local/lib/hcma_tool/tool_guest.py"

echo "==> installing static side-channel probe (rdtsc timing) ..."
# Binario C ESTÁTICO con rdtsc/clflush para el PoC de canal lateral en el guest (escenario B).
# Estático porque rootfs-lean NO trae gcc ni libc dinámica (usa busybox): se compila acá (host)
# y se copia. Determinista para un gcc dado (sin timestamps embebidos).
gcc -static -O2 -o "$ROOTFS/usr/local/lib/hcma_tool/sidechannel_probe" -x c - <<'CEOF'
#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <sched.h>
#include <x86intrin.h>

static inline uint64_t rd(void *p) {
    unsigned aux; uint64_t t0, t1;
    _mm_mfence();
    t0 = __rdtscp(&aux); asm volatile("lfence" ::: "memory");
    volatile uint8_t v = *(volatile uint8_t *)p;
    asm volatile("lfence" ::: "memory"); t1 = __rdtscp(&aux); (void)v;
    return t1 - t0;
}

int main(int argc, char **argv) {
    int size_mb = (argc > 1) ? atoi(argv[1]) : 4;
    int stride  = (argc > 2) ? atoi(argv[2]) : 64;
    int iters   = (argc > 3) ? atoi(argv[3]) : 100000;
    int cpu     = (argc > 4) ? atoi(argv[4]) : -1;
    if (cpu >= 0) { cpu_set_t s; CPU_ZERO(&s); CPU_SET(cpu, &s); sched_setaffinity(0, sizeof(s), &s); }
    size_t sz = (size_t)size_mb * 1024 * 1024;
    uint8_t *buf = malloc(sz);
    if (!buf) { fprintf(stderr, "malloc fail\n"); return 2; }
    for (size_t i = 0; i < sz; i++) buf[i] = (uint8_t)i;
    uint64_t sum = 0, mn = ~0ULL, mx = 0;
    int j = 0;
    for (int i = 0; i < iters; i++) {
        uint64_t d = rd(&buf[((size_t)j * stride) % sz]);
        sum += d; if (d < mn) mn = d; if (d > mx) mx = d;
        j = (j + 1) % (int)(sz / stride);
    }
    printf("size_mb=%d stride=%d iters=%d avg=%lu min=%lu max=%lu\n",
           size_mb, stride, iters, sum / iters, mn, mx);
    return 0;
}
CEOF
chmod 755 "$ROOTFS/usr/local/lib/hcma_tool/sidechannel_probe"

echo "==> creating $IMG (${SIZE_MB}M) ..."
# limpiar un mount fantasma de una corrida anterior (defensivo)
umount -l "$IMG" 2>/dev/null || true
rm -f "$IMG"
truncate -s "${SIZE_MB}M" "$IMG"
# mke2fs -d copia el rootfs directo al filesystem en UN solo paso (sin mount/cp/umount).
# El ciclo mount->cp->umount escribía s_mtime/s_wtime con el reloj del kernel (no
# SOURCE_DATE_EPOCH) y rompía la reproducibilidad bit a bit. -d lo evita.
mkfs.ext4 -F -U "$LEAN_IMAGE_UUID" -E "hash_seed=$LEAN_IMAGE_UUID" -d "$ROOTFS" "$IMG" >/dev/null 2>&1

echo "==> rootfs-lean.ext4 ready: $IMG ($(du -sh "$IMG" | cut -f1))"
echo "    hash: sha256:$(sha256sum "$IMG" | cut -d' ' -f1)"
