#!/usr/bin/env sh
set -eu

# Build the portable 3-file WebAssembly runtime bundle:
#   <OUT_DIR>/blink.js
#   <OUT_DIR>/blink.wasm
#   <OUT_DIR>/vine-x86_64-musl  (static ELF, zero sysroot / zero Alpine overlay)

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
OUT_DIR="${1:-$ROOT/build/wasm}"
BLINK_DIR="${BLINK_DIR:-/tmp/blink}"

mkdir -p "$OUT_DIR"

if [ ! -d "$BLINK_DIR/.git" ]; then
    rm -rf "$BLINK_DIR"
    git clone --depth 1 https://github.com/jart/blink.git "$BLINK_DIR"
fi

python3 "$ROOT/scripts/patch-blink.py" wasm "$BLINK_DIR"

mkdir -p "$BLINK_DIR/o/wasm/blink"
(
    cd "$BLINK_DIR"
    SRCS=$(find blink -maxdepth 1 -name '*.c' ! -name 'blinkenlights.c' ! -name 'oneoff.c' ! -name 'compress.c' | sort)
    printf '%s\n' $SRCS | xargs -P "$(nproc 2>/dev/null || echo 4)" -I{} \
        emcc -O3 -flto -pthread -msimd128 -fwasm-exceptions -sSUPPORT_LONGJMP=wasm \
            -D_FILE_OFFSET_BITS=64 -D_DEFAULT_SOURCE -D_BSD_SOURCE -D_GNU_SOURCE \
            -U_FORTIFY_SOURCE -iquote. \
            -DCONFIG_ARGUMENTS='""' -DBUILD_TOOLCHAIN='"emcc"' -DBUILD_TIMESTAMP='"build"' \
            -DBLINK_COMMITS='"1"' -DBLINK_UNAME_V='"wasm"' -DBLINK_GITSHA='"0"' -DBUILD_MODE='"wasm"' \
            -c {} -o "$BLINK_DIR/o/wasm/{}.o"
    emcc -O3 -flto -pthread -msimd128 -fwasm-exceptions -sSUPPORT_LONGJMP=wasm \
        -sNODERAWFS=1 -sPROXY_TO_PTHREAD -sPTHREAD_POOL_SIZE=16 \
        -sSTACK_SIZE=2MB -sDEFAULT_PTHREAD_STACK_SIZE=2MB \
        -sINITIAL_MEMORY=256MB -sALLOW_MEMORY_GROWTH=1 -sMAXIMUM_MEMORY=4GB \
        -sEXIT_RUNTIME=1 -sENVIRONMENT=node,worker \
        "$BLINK_DIR"/o/wasm/blink/*.o -o "$OUT_DIR/blink.js"
)

if command -v docker >/dev/null 2>&1; then
    docker run --rm -v "$ROOT:/work" -v "$OUT_DIR:/out" -w /work alpine:3.21 sh -c \
        "apk add --no-cache gcc musl-dev linux-headers >/dev/null && \
         SRCS='runtime/aes.c runtime/pssh.c runtime/profile.c runtime/cdm.c runtime/extract.c runtime/pe_linux.c' && \
         gcc -O3 -static -Iinclude -DVINE_STATIC -DVINE_NO_DLADDR -Wall -Wextra -o /out/vine-x86_64-musl \$SRCS cli/main.c -lpthread && \
         gcc -O3 -static -Iinclude -DVINE_STATIC -DVINE_NO_DLADDR -Wall -Wextra -o /out/test_vine-x86_64-musl \$SRCS tests/test_vine.c -lpthread && \
         strip /out/vine-x86_64-musl /out/test_vine-x86_64-musl && \
         chown $(id -u):$(id -g) /out/vine-x86_64-musl /out/test_vine-x86_64-musl"
else
    SRCS="runtime/aes.c runtime/pssh.c runtime/profile.c runtime/cdm.c runtime/extract.c runtime/pe_linux.c"
    "${MUSL_CC:-x86_64-linux-musl-gcc}" -O3 -static -I"$ROOT/include" -DVINE_STATIC -DVINE_NO_DLADDR \
        -Wall -Wextra -o "$OUT_DIR/vine-x86_64-musl" $SRCS "$ROOT/cli/main.c" -lpthread
fi

ls -lh "$OUT_DIR/blink.js" "$OUT_DIR/blink.wasm" "$OUT_DIR/vine-x86_64-musl"
