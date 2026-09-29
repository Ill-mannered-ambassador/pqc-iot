/*
 * PQC IoT demo - server (host side).
 *
 * Stage 1: on HELLO, generate a fresh ephemeral ML-KEM-768 keypair and
 * return the encoded public key. Decapsulation and AEAD follow in stage 2.
 *
 * The keypair is ephemeral by design: it is generated per session, used
 * once, and freed. A compromise of the server's long-term state therefore
 * cannot decrypt previously recorded sessions.
 */

#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/wc_mlkem.h>
#include <wolfssl/wolfcrypt/random.h>

#include "proto.h"

/* If wolfSSL's own sizes disagree with proto.h, fail the build rather than
 * silently truncating a key at runtime. */
_Static_assert(WC_ML_KEM_768_PUBLIC_KEY_SIZE  == KEM_PK_LEN,
               "KEM_PK_LEN does not match wolfSSL");
_Static_assert(WC_ML_KEM_768_CIPHER_TEXT_SIZE == KEM_CT_LEN,
               "KEM_CT_LEN does not match wolfSSL");

/* Per-session state. One session at a time is enough for this demo. */
struct session {
    MlKemKey *kem;                  /* ephemeral keypair, NULL when idle */
    struct sockaddr_in peer;
    socklen_t peer_len;
};

static void hexdump(const char *label, const uint8_t *p, size_t n)
{
    printf("%s (%zu bytes): ", label, n);
    for (size_t i = 0; i < n && i < 16; i++)
        printf("%02x", p[i]);
    if (n > 16)
        printf("...");
    printf("\n");
}

static void session_reset(struct session *s)
{
    if (s->kem != NULL) {
        wc_MlKemKey_Free(s->kem);
        s->kem = NULL;
    }
    memset(&s->peer, 0, sizeof(s->peer));
    s->peer_len = 0;
}

/*
 * Generate a fresh keypair and send its public key to the peer.
 * Returns 0 on success, -1 on failure (session left reset).
 */
static int handle_hello(int sock, struct session *s, WC_RNG *rng,
                        const struct sockaddr_in *peer, socklen_t peer_len)
{
    int ret;

    /* Any previous session is abandoned: its private key is freed here and
     * never reused, so a new HELLO cannot resume an old session's keys. */
    session_reset(s);

    s->kem = wc_MlKemKey_New(WC_ML_KEM_768, NULL, INVALID_DEVID);
    if (s->kem == NULL) {
        fprintf(stderr, "wc_MlKemKey_New failed\n");
        return -1;
    }

    ret = wc_MlKemKey_MakeKey(s->kem, rng);
    if (ret != 0) {
        fprintf(stderr, "wc_MlKemKey_MakeKey failed: %d\n", ret);
        session_reset(s);
        return -1;
    }

    /* Header + public key must fit one datagram: 3 + 1184 = 1187 bytes. */
    uint8_t out[MSG_HDR_LEN + KEM_PK_LEN];

    ret = wc_MlKemKey_EncodePublicKey(s->kem, out + MSG_HDR_LEN, KEM_PK_LEN);
    if (ret != 0) {
        fprintf(stderr, "wc_MlKemKey_EncodePublicKey failed: %d\n", ret);
        session_reset(s);
        return -1;
    }

    msg_put_hdr(out, MSG_KEM_PK, KEM_PK_LEN);

    if (sendto(sock, out, sizeof(out), 0,
               (const struct sockaddr *)peer, peer_len) < 0) {
        perror("sendto");
        session_reset(s);
        return -1;
    }

    s->peer     = *peer;
    s->peer_len = peer_len;

    hexdump("  sent public key", out + MSG_HDR_LEN, KEM_PK_LEN);
    printf("  session open, awaiting ciphertext\n");
    return 0;
}

int main(void)
{
    int rc = 1;
    WC_RNG rng;
    struct session sess = { .kem = NULL };
    int rng_ready = 0;

    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) { perror("socket"); return 1; }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port        = htons(SERVER_PORT);

    if (bind(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        goto out;
    }

    if (wc_InitRng(&rng) != 0) {
        fprintf(stderr, "wc_InitRng failed\n");
        goto out;
    }
    rng_ready = 1;

    printf("listening on 0.0.0.0:%d\n", SERVER_PORT);

    for (;;) {
        uint8_t buf[MAX_DGRAM];
        struct sockaddr_in peer;
        socklen_t peer_len = sizeof(peer);

        ssize_t n = recvfrom(sock, buf, sizeof(buf), 0,
                             (struct sockaddr *)&peer, &peer_len);
        if (n < 0) { perror("recvfrom"); continue; }

        char ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &peer.sin_addr, ip, sizeof(ip));

        uint8_t  type;
        uint16_t len;

        /* Reject anything that is not a well-formed frame before looking at
         * its contents: a short or over-long datagram never reaches the
         * crypto path. */
        if (msg_get_hdr(buf, (uint32_t)n, &type, &len) != 0) {
            printf("malformed frame from %s:%u (%zd bytes), dropped\n",
                   ip, ntohs(peer.sin_port), n);
            continue;
        }

        printf("rx type=0x%02x len=%u from %s:%u\n",
               type, len, ip, ntohs(peer.sin_port));

        switch (type) {
        case MSG_HELLO:
            if (handle_hello(sock, &sess, &rng, &peer, peer_len) != 0)
                printf("  hello handling failed\n");
            break;

        case MSG_KEM_CT:
            printf("  ciphertext received (stage 2 not implemented yet)\n");
            break;

        default:
            printf("  unexpected message type, dropped\n");
            break;
        }
    }

    rc = 0;

out:
    session_reset(&sess);
    if (rng_ready)
        wc_FreeRng(&rng);
    close(sock);
    return rc;
}
