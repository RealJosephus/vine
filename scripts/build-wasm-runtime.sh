#!/usr/bin/env sh
set -eu

# Build the portable self-contained WebAssembly runtime bundle:
#   <OUT_DIR>/blink.js + blink.wasm         (Node.js + NODERAWFS + pthreads)
#   <OUT_DIR>/blink-web.js + blink-web.wasm (Browser ES module + MEMFS + pthreads, COOP/COEP)
#   <OUT_DIR>/blink-st.js + blink-st.wasm   (Single-threaded cooperative ES module, zero COOP/COEP/SAB:
#                                            plain web, Firefox extensions, MV3 SW, Cloudflare Workers)
#   <OUT_DIR>/vine-x86_64-musl              (static ELF with embedded CDM)

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
OUT_ARG="${1:-$ROOT/build/wasm}"
mkdir -p "$OUT_ARG"
OUT_DIR="$(CDPATH= cd -- "$OUT_ARG" && pwd)"
BLINK_DIR="${BLINK_DIR:-/tmp/blink}"
# Tuning knobs (used by the CI wasm-bench matrix): optimisation level and extra compile/link flags.
WASM_OPT="${WASM_OPT:--O3}"
WASM_CFLAGS="${WASM_CFLAGS:-}"
WASM_LDFLAGS="${WASM_LDFLAGS:-}"
WASM_SIMD="${WASM_SIMD--msimd128}"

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
        emcc $WASM_OPT -flto -DNDEBUG -pthread $WASM_SIMD -fwasm-exceptions -sSUPPORT_LONGJMP=wasm $WASM_CFLAGS \
            -D_FILE_OFFSET_BITS=64 -D_DEFAULT_SOURCE -D_BSD_SOURCE -D_GNU_SOURCE \
            -U_FORTIFY_SOURCE -iquote. \
            -DCONFIG_ARGUMENTS='""' -DBUILD_TOOLCHAIN='"emcc"' -DBUILD_TIMESTAMP='"build"' \
            -DBLINK_COMMITS='"1"' -DBLINK_UNAME_V='"wasm"' -DBLINK_GITSHA='"0"' -DBUILD_MODE='"wasm"' \
            -c {} -o "$BLINK_DIR/o/wasm/{}.o"
    emcc $WASM_OPT -flto -DNDEBUG -pthread $WASM_SIMD -fwasm-exceptions -sSUPPORT_LONGJMP=wasm $WASM_CFLAGS $WASM_LDFLAGS \
        -sNODERAWFS=1 -sPROXY_TO_PTHREAD -sPTHREAD_POOL_SIZE=16 \
        -sSTACK_SIZE=1MB -sDEFAULT_PTHREAD_STACK_SIZE=1MB \
        -sINITIAL_MEMORY=64MB -sALLOW_MEMORY_GROWTH=1 -sMEMORY_GROWTH_GEOMETRIC_CAP=2MB -sMAXIMUM_MEMORY=4GB \
        -sALLOW_TABLE_GROWTH=1 -sEXIT_RUNTIME=1 -sENVIRONMENT=node,worker \
        "$BLINK_DIR"/o/wasm/blink/*.o -o "$OUT_DIR/blink.js"
    # Browser flavour: same objects, no NODERAWFS (guest binary + RPC dir live in MEMFS), ES module factory.
    emcc $WASM_OPT -flto -DNDEBUG -pthread $WASM_SIMD -fwasm-exceptions -sSUPPORT_LONGJMP=wasm $WASM_CFLAGS $WASM_LDFLAGS \
        -sPROXY_TO_PTHREAD -sPTHREAD_POOL_SIZE=4 -sPTHREAD_POOL_SIZE_STRICT=0 \
        -sSTACK_SIZE=1MB -sDEFAULT_PTHREAD_STACK_SIZE=1MB \
        -sINITIAL_MEMORY=64MB -sALLOW_MEMORY_GROWTH=1 -sMEMORY_GROWTH_GEOMETRIC_CAP=2MB -sMAXIMUM_MEMORY=2GB \
        -sALLOW_TABLE_GROWTH=1 -sEXIT_RUNTIME=1 -sENVIRONMENT=web,worker \
        -sMODULARIZE=1 -sEXPORT_ES6=1 -sEXPORT_NAME=createBlink \
        -sFORCE_FILESYSTEM=1 -sEXPORTED_RUNTIME_METHODS=FS,ENV,HEAPU8 \
        "$BLINK_DIR"/o/wasm/blink/*.o -o "$OUT_DIR/blink-web.js"

    # Single-threaded cooperative flavour: NO -pthread, NO SharedArrayBuffer, NO COOP/COEP required.
    # Runs in plain web pages, Firefox extensions, Chrome MV3 Service Workers, Node.js, and Cloudflare Workers.
    mkdir -p "$BLINK_DIR/o/wasm-st/blink"
    printf '%s\n' $SRCS | xargs -P "$(nproc 2>/dev/null || echo 4)" -I{} \
        emcc $WASM_OPT -flto -DNDEBUG -DDISABLE_THREADS -DVINE_COOP_THREADS $WASM_SIMD \
            -fwasm-exceptions -sSUPPORT_LONGJMP=wasm $WASM_CFLAGS \
            -D_FILE_OFFSET_BITS=64 -D_DEFAULT_SOURCE -D_BSD_SOURCE -D_GNU_SOURCE \
            -U_FORTIFY_SOURCE -iquote. \
            -DCONFIG_ARGUMENTS='""' -DBUILD_TOOLCHAIN='"emcc"' -DBUILD_TIMESTAMP='"build"' \
            -DBLINK_COMMITS='"1"' -DBLINK_UNAME_V='"wasm-st"' -DBLINK_GITSHA='"0"' -DBUILD_MODE='"wasm-st"' \
            -c {} -o "$BLINK_DIR/o/wasm-st/{}.o"
    emcc $WASM_OPT -flto -DNDEBUG -DDISABLE_THREADS -DVINE_COOP_THREADS $WASM_SIMD \
        -fwasm-exceptions -sSUPPORT_LONGJMP=wasm $WASM_CFLAGS $WASM_LDFLAGS \
        -sSTACK_SIZE=512KB \
        -sINITIAL_MEMORY=32MB -sALLOW_MEMORY_GROWTH=1 -sMEMORY_GROWTH_GEOMETRIC_CAP=2MB -sMAXIMUM_MEMORY=1GB \
        -sALLOW_TABLE_GROWTH=1 -sEXIT_RUNTIME=0 -sENVIRONMENT=web,webview,worker \
        -sMODULARIZE=1 -sEXPORT_ES6=1 -sEXPORT_NAME=createBlinkSt \
        -sFORCE_FILESYSTEM=1 -sEXPORTED_RUNTIME_METHODS=FS,ENV,HEAPU8 \
        -sEXPORTED_FUNCTIONS=_main,_vine_st_step,_vine_st_exit_code \
        "$BLINK_DIR"/o/wasm-st/blink/*.o -o "$OUT_DIR/blink-st.js"
)

if command -v docker >/dev/null 2>&1; then
    docker run --rm -v "$ROOT:/work" -v "$OUT_DIR:/out" -w /work alpine:3.21 sh -c \
        "apk add --no-cache gcc musl-dev linux-headers >/dev/null && \
         SRCS='runtime/aes.c runtime/pssh.c runtime/profile.c runtime/cdm.c runtime/extract.c runtime/pe_linux.c runtime/cdm_embed.c runtime/cdm_embed.S' && \
         gcc -O3 -static -Iinclude -Wa,-I. -DVINE_STATIC -DVINE_NO_DLADDR -DVINE_EMBED_CDM -Wall -Wextra -o /out/vine-x86_64-musl \$SRCS cli/main.c -lpthread && \
         gcc -O3 -static -Iinclude -Wa,-I. -DVINE_STATIC -DVINE_NO_DLADDR -DVINE_EMBED_CDM -Wall -Wextra -o /out/test_vine-x86_64-musl \$SRCS tests/test_vine.c -lpthread && \
         strip /out/vine-x86_64-musl /out/test_vine-x86_64-musl && \
         chown $(id -u):$(id -g) /out/vine-x86_64-musl /out/test_vine-x86_64-musl"
else
    (
        cd "$ROOT"
        SRCS="runtime/aes.c runtime/pssh.c runtime/profile.c runtime/cdm.c runtime/extract.c runtime/pe_linux.c runtime/cdm_embed.c runtime/cdm_embed.S"
        "${MUSL_CC:-x86_64-linux-musl-gcc}" -O3 -static -Iinclude -Wa,-I. -DVINE_STATIC -DVINE_NO_DLADDR -DVINE_EMBED_CDM \
            -Wall -Wextra -o "$OUT_DIR/vine-x86_64-musl" $SRCS cli/main.c -lpthread
    )
fi

ls -lh "$OUT_DIR/blink.js" "$OUT_DIR/blink.wasm" "$OUT_DIR/blink-web.js" "$OUT_DIR/blink-web.wasm" "$OUT_DIR/blink-st.js" "$OUT_DIR/blink-st.wasm" "$OUT_DIR/vine-x86_64-musl"
