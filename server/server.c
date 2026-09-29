/* UDP echo server - milestone 1 (no crypto yet). */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include "proto.h"

int main(void)
{
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) { perror("socket"); return 1; }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);  /* 127.0.0.1 only, for now */
    addr.sin_port        = htons(SERVER_PORT);

    if (bind(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(sock);
        return 1;
    }
    printf("listening on 127.0.0.1:%d\n", SERVER_PORT);

    for (;;) {
        uint8_t buf[MAX_DGRAM];
        struct sockaddr_in peer;
        socklen_t peer_len = sizeof(peer);

        ssize_t n = recvfrom(sock, buf, sizeof(buf), 0,
                             (struct sockaddr *)&peer, &peer_len);
        if (n < 0) { perror("recvfrom"); continue; }

        char ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &peer.sin_addr, ip, sizeof(ip));
        printf("rx %zd bytes from %s:%u: %.*s\n",
               n, ip, ntohs(peer.sin_port), (int)n, (char *)buf);

        if (sendto(sock, buf, (size_t)n, 0,
                   (struct sockaddr *)&peer, peer_len) < 0)
            perror("sendto");
    }
}
