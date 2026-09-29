CC      = gcc
CFLAGS  = -Wall -Wextra -Wpedantic -O2 -g -Icommon
all: server/server client/client
server/server: server/server.c
	$(CC) $(CFLAGS) -o $@ $<
client/client: client/client.c
	$(CC) $(CFLAGS) -o $@ $<
clean:
	rm -f server/server client/client
