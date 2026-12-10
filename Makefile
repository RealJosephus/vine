CC        ?= cc
CFLAGS    ?= -O3 -Wall -Wextra -Iinclude
LDFLAGS   ?=
LDLIBS    ?= -lpthread
OUT       ?= build
EMBED_CDM ?= 1

CORE_SRCS := runtime/aes.c runtime/pssh.c runtime/profile.c runtime/cdm.c runtime/extract.c runtime/cdm_embed.c

ifeq ($(EMBED_CDM),1)
  CORE_SRCS += runtime/cdm_embed.S
  EMBED_FLAGS := -DVINE_EMBED_CDM -Wa,-I.
else
  EMBED_FLAGS :=
endif

ifeq ($(TARGET_OS),windows)
  PLAT_SRC := runtime/pe_win32.c
  SHLIB    := $(OUT)/vine.dll
  CLI_BIN  := $(OUT)/vine.exe
  TEST_BIN := $(OUT)/test_vine.exe
  LDLIBS   :=
  SHFLAGS  := -shared -DVINE_BUILDING_SHARED
  STFLAGS  := -DVINE_STATIC
else
  PLAT_SRC := runtime/pe_linux.c
  SHLIB    := $(OUT)/libvine.so
  CLI_BIN  := $(OUT)/vine
  TEST_BIN := $(OUT)/test_vine
  SHFLAGS  := -shared -fPIC -fvisibility=hidden -DVINE_BUILDING_SHARED
  STFLAGS  := -rdynamic
endif

ALL_SRCS := $(CORE_SRCS) $(PLAT_SRC)

.PHONY: all clean shared cli static-cli test

all: shared cli test

$(OUT):
	mkdir -p $(OUT)

shared: $(SHLIB)

$(SHLIB): $(ALL_SRCS) include/vine.h runtime/vine_internal.h | $(OUT)
	$(CC) $(CFLAGS) $(EMBED_FLAGS) $(SHFLAGS) -o $@ $(ALL_SRCS) $(LDFLAGS) $(LDLIBS)

cli: $(CLI_BIN)

$(CLI_BIN): $(ALL_SRCS) cli/main.c include/vine.h runtime/vine_internal.h | $(OUT)
	$(CC) $(CFLAGS) $(EMBED_FLAGS) $(STFLAGS) -o $@ $(ALL_SRCS) cli/main.c $(LDFLAGS) $(LDLIBS)

static-cli: $(ALL_SRCS) cli/main.c include/vine.h runtime/vine_internal.h | $(OUT)
	$(CC) $(CFLAGS) $(EMBED_FLAGS) -static -DVINE_STATIC -DVINE_NO_DLADDR -o $(OUT)/vine-x86_64-musl $(ALL_SRCS) cli/main.c $(LDFLAGS) $(LDLIBS)

test: $(TEST_BIN)

$(TEST_BIN): $(ALL_SRCS) tests/test_vine.c include/vine.h runtime/vine_internal.h | $(OUT)
	$(CC) $(CFLAGS) $(EMBED_FLAGS) $(STFLAGS) -o $@ $(ALL_SRCS) tests/test_vine.c $(LDFLAGS) $(LDLIBS)

clean:
	rm -rf $(OUT)
