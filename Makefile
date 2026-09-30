# Host-side targets only. The client is RISC-V firmware (firmware/main.c),
# built inside the LiteX simulator tree with its own Makefile.

CC      = gcc
CFLAGS  = -Wall -Wextra -Wpedantic -O2 -g -Icommon -I/usr/local/include
LDFLAGS = -L/usr/local/lib
LDLIBS  = -lwolfssl

all: server/server tools/gen_identity

server/server: server/server.c common/proto.h
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS) $(LDLIBS)

tools/gen_identity: tools/gen_identity.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS) $(LDLIBS)

clean:
	rm -f server/server tools/gen_identity

.PHONY: all clean
