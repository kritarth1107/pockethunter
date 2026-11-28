# Host unit tests for the PocketHunter firmware protocol logic.
#   make -C firmware/test          build and run
#   make -C firmware/test asan     same with AddressSanitizer + UBSan
#   make -C firmware/test clean
CC      ?= cc
MAIN    := ../main
MONO    := ../components/monocypher/src
CFLAGS  ?= -O1 -g
WFLAGS  := -std=c11 -Wall -Wextra -Werror -Wshadow -Wconversion -Wno-sign-conversion \
           -I$(MAIN) -I$(MONO) -I$(MONO)/optional

SRCS := test_main.c \
        $(MAIN)/ph_proto.c $(MAIN)/ph_util.c $(MAIN)/ph_unlock.c $(MAIN)/ph_guard.c \
        $(MAIN)/ph_screen.c $(MAIN)/ph_font.c
# Monocypher is upstream code: compile without our extra warnings.
MONO_SRCS := $(MONO)/monocypher.c $(MONO)/optional/monocypher-ed25519.c
MONO_OBJS := monocypher.o monocypher-ed25519.o

BIN := ph_tests

.PHONY: all test asan clean
all: test

$(BIN): $(SRCS) $(MONO_OBJS) $(wildcard $(MAIN)/*.h)
	$(CC) $(CFLAGS) $(WFLAGS) -o $@ $(SRCS) $(MONO_OBJS)

monocypher.o: $(MONO)/monocypher.c
	$(CC) -std=c99 -O2 $(EXTRA_MONO) -I$(MONO) -c -o $@ $<

monocypher-ed25519.o: $(MONO)/optional/monocypher-ed25519.c
	$(CC) -std=c99 -O2 $(EXTRA_MONO) -I$(MONO) -I$(MONO)/optional -c -o $@ $<

test: $(BIN)
	./$(BIN)

asan: clean
	$(MAKE) test CFLAGS="-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer" \
	        EXTRA_MONO="-fsanitize=address,undefined"

clean:
	rm -f $(BIN) *.o
