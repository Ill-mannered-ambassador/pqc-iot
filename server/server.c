/*
 * PQC IoT demo - server (host side).
 *
 * Session flow:
 *
 *   1.  <- HELLO            from the device
 *   2.  -> ML-KEM-768 public key (fresh ephemeral keypair, 1184 B)
 *   2b. -> ML-DSA-65 signature over that public key (3309 B, sent as
 *          MSG_SIG fragments), made with the server's long-term identity
 *          key; the device verifies it against its pinned copy of the
 *          server public key before encapsulating
 *   3.  <- ciphertext       (1088 B)
 *   4.  decapsulate -> shared secret; HKDF -> AES-256 key
 *   5.  <- AES-256-GCM protected message, decrypted and authenticated
 *
 * The ML-KEM keypair is ephemeral: generated per session, used once,
 * freed. A later compromise of the server therefore cannot decrypt
 * recorded sessions, since the private key no longer exists anywhere.
 * The ML-DSA identity key is long-term and is loaded from
 * server/server_identity.key (produced by tools/gen_identity).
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
#include <wolfssl/wolfcrypt/hmac.h>
#include <wolfssl/wolfcrypt/aes.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include "proto.h"
#include <wolfssl/wolfcrypt/dilithium.h>
#include <wolfssl/wolfcrypt/wc_mldsa.h>

/* If wolfSSL's sizes disagree with proto.h, fail the build rather than
 * silently truncating a key at runtime. */
_Static_assert(WC_ML_KEM_768_PUBLIC_KEY_SIZE  == KEM_PK_LEN,
               "KEM_PK_LEN does not match wolfSSL");
_Static_assert(WC_ML_KEM_768_CIPHER_TEXT_SIZE == KEM_CT_LEN,
               "KEM_CT_LEN does not match wolfSSL");
static MlDsaKey g_id_key;
static int      g_id_ready = 0;

#define IDENTITY_PATH "server/server_identity.key"
/* MSG_DATA payload: 8-byte counter || ciphertext || 16-byte tag */
#define DATA_OVERHEAD   (8 + AEAD_TAG_LEN)

struct session {
    MlKemKey          *kem;          /* ephemeral keypair, NULL when idle  */
    uint8_t            pk[KEM_PK_LEN];   /* kept for transcript binding */
    uint8_t            key[AEAD_KEY_LEN];
    int                have_key;
    uint64_t           last_c2s;     /* highest counter accepted so far    */
    int                seen_data;
    struct sockaddr_in peer;
    socklen_t          peer_len;
};

static void hexdump(const char *label, const uint8_t *p, size_t n)
{
    printf("%s", label);
    for (size_t i = 0; i < n; i++)
        printf("%02x", p[i]);
    printf("\n");
}

static void session_reset(struct session *s)
{
    if (s->kem != NULL) {
        wc_MlKemKey_Free(s->kem);
        s->kem = NULL;
    }
    memset(s->key, 0, sizeof(s->key));
    s->have_key  = 0;
    s->last_c2s  = 0;
    s->seen_data = 0;
    memset(&s->peer, 0, sizeof(s->peer));
    s->peer_len  = 0;
}

/* ------------------------------------------------------------------ */
static int load_identity(void)
{
    FILE *fp = fopen(IDENTITY_PATH, "rb");
    if (!fp) { perror(IDENTITY_PATH); return -1; }
 
    /* The raw private key is 4032 bytes; read whatever the file holds. */
    static uint8_t priv[8192];
    size_t n = fread(priv, 1, sizeof(priv), fp);
    fclose(fp);
    if (n == 0 || n == sizeof(priv)) {
        fprintf(stderr, "identity key: bad size %zu\n", n);
        return -1;
    }
 
    if (wc_MlDsaKey_Init(&g_id_key, NULL, INVALID_DEVID) != 0) {
        fprintf(stderr, "MlDsaKey_Init failed\n");
        return -1;
    }
    if (wc_MlDsaKey_SetParams(&g_id_key, WC_ML_DSA_65) != 0) {
        fprintf(stderr, "MlDsaKey_SetParams failed\n");
        wc_MlDsaKey_Free(&g_id_key);
        return -1;
    }
    if (wc_MlDsaKey_ImportPrivRaw(&g_id_key, priv, (word32)n) != 0) {
        fprintf(stderr, "ImportPrivRaw failed\n");
        wc_MlDsaKey_Free(&g_id_key);
        return -1;
    }
 
    /* Wipe the local copy; the key now lives inside g_id_key. */
    memset(priv, 0, sizeof(priv));
    g_id_ready = 1;
    printf("server identity loaded (ML-DSA-65)\n");
    return 0;
}
static int send_signature(int sock, const uint8_t *pk,
                          const struct sockaddr_in *peer, socklen_t peer_len)
{
    if (!g_id_ready) {
        fprintf(stderr, "  no identity key loaded\n");
        return -1;
    }

    /* Sign the raw ML-KEM public key. Because that key is ephemeral, the
     * signature is effectively bound to this session: a replayed old
     * signature carries an old pk the server no longer has the private
     * half of, so the client's later encapsulation would target a key
     * nobody can decapsulate. */
    static uint8_t sig[MLDSA_SIG_LEN];
    word32 sig_len = sizeof(sig);

    /* Sign needs an RNG (ML-DSA signing is randomized). Reuse a local one. */
    WC_RNG srng;
    if (wc_InitRng(&srng) != 0) {
        fprintf(stderr, "  sign RNG init failed\n");
        return -1;
    }

    int ret = wc_MlDsaKey_Sign(&g_id_key,sig, &sig_len,
                               pk, KEM_PK_LEN, &srng);
    wc_FreeRng(&srng);

    if (ret != 0) {
        fprintf(stderr, "  ML-DSA sign failed: %d\n", ret);
        return -1;
    }
    if (sig_len != MLDSA_SIG_LEN) {
        fprintf(stderr, "  unexpected signature length %u\n", sig_len);
        return -1;
    }

    /* Fragment the signature across SIG_FRAG_COUNT datagrams. */
    uint8_t count = (uint8_t)SIG_FRAG_COUNT;
    for (uint8_t idx = 0; idx < count; idx++) {
        uint32_t off  = (uint32_t)idx * SIG_FRAG_DATA;
        uint16_t flen = (uint16_t)((sig_len - off < SIG_FRAG_DATA)
                                 ? (sig_len - off) : SIG_FRAG_DATA);

        uint8_t dgram[MSG_HDR_LEN + SIG_FRAG_HDR + SIG_FRAG_DATA];
        uint8_t *body = dgram + MSG_HDR_LEN;

        sig_put_frag_hdr(body, idx, count, (uint16_t)sig_len);
        memcpy(body + SIG_FRAG_HDR, sig + off, flen);

        uint16_t payload = (uint16_t)(SIG_FRAG_HDR + flen);
        msg_put_hdr(dgram, MSG_SIG, payload);

        if (sendto(sock, dgram, MSG_HDR_LEN + payload, 0,
                   (const struct sockaddr *)peer, peer_len) < 0) {
            perror("  sendto sig fragment");
            return -1;
        }
	usleep(200000);
    }

    printf("  signed ML-KEM public key, sent %u signature fragments (%u bytes)\n",
           count, sig_len);
    return 0;
}

static int handle_hello(int sock, struct session *s, WC_RNG *rng,
                        const struct sockaddr_in *peer, socklen_t peer_len)
{
    int ret;

    /* Abandon any previous session: its private key is freed here and is
     * never reused, so a new HELLO cannot resume old key material. */
    session_reset(s);

    s->kem = wc_MlKemKey_New(WC_ML_KEM_768, NULL, INVALID_DEVID);
    if (s->kem == NULL) {
        fprintf(stderr, "  wc_MlKemKey_New failed\n");
        return -1;
    }

    ret = wc_MlKemKey_MakeKey(s->kem, rng);
    if (ret != 0) {
        fprintf(stderr, "  wc_MlKemKey_MakeKey failed: %d\n", ret);
        session_reset(s);
        return -1;
    }

    uint8_t out[MSG_HDR_LEN + KEM_PK_LEN];

    ret = wc_MlKemKey_EncodePublicKey(s->kem, out + MSG_HDR_LEN, KEM_PK_LEN);
    if (ret != 0) {
        fprintf(stderr, "  EncodePublicKey failed: %d\n", ret);
        session_reset(s);
        return -1;
    }
    memcpy(s->pk, out + MSG_HDR_LEN, KEM_PK_LEN);
    msg_put_hdr(out, MSG_KEM_PK, KEM_PK_LEN);

    if (sendto(sock, out, sizeof(out), 0,
               (const struct sockaddr *)peer, peer_len) < 0) {
        perror("  sendto");
        session_reset(s);
        return -1;
    }

    s->peer     = *peer;
    s->peer_len = peer_len;

    printf("  fresh ephemeral keypair generated, public key sent (%d bytes)\n",
           KEM_PK_LEN);
    hexdump("    pk[0..15] ", out + MSG_HDR_LEN, 16);
    if (send_signature(sock, out + MSG_HDR_LEN, peer, peer_len) != 0) {
        session_reset(s);
        return -1;
    }
    
    return 0;
}

/* Decapsulate the client's ciphertext and derive the session key. */
static int handle_kem_ct(struct session *s,
                         const uint8_t *ct, uint16_t ct_len)
{
    int ret;

    if (s->kem == NULL) {
        fprintf(stderr, "  ciphertext with no session in progress\n");
        return -1;
    }
    if (ct_len != KEM_CT_LEN) {
        fprintf(stderr, "  ciphertext length %u, expected %d\n",
                ct_len, KEM_CT_LEN);
        return -1;
    }

    uint8_t ss[KEM_SS_LEN];

    ret = wc_MlKemKey_Decapsulate(s->kem, ss, ct, ct_len);
    if (ret != 0) {
        fprintf(stderr, "  Decapsulate failed: %d\n", ret);
        memset(ss, 0, sizeof(ss));
        return -1;
    }

    hexdump("    shared secret ", ss, KEM_SS_LEN);

    /*
     * Note on ML-KEM decapsulation: it does not report "wrong ciphertext".
     * A tampered ciphertext yields a different but well-formed secret
     * (implicit rejection, FIPS 203). Detection therefore happens at the
     * AEAD layer, where the GCM tag check fails because the two sides
     * derived different keys.
     */

    /* Transcript binding: the session key commits to the exact handshake
     * messages seen. Any tampering with pk or ct in flight makes the two
     * sides derive different keys, so the first AEAD tag check fails.
     * Neither side transmits anything extra: both already hold pk and ct. */
    uint8_t transcript[WC_SHA256_DIGEST_SIZE];
    wc_Sha256 sha;

    if (wc_InitSha256(&sha) != 0 ||
        wc_Sha256Update(&sha, s->pk, KEM_PK_LEN) != 0 ||
        wc_Sha256Update(&sha, ct, ct_len)        != 0 ||
        wc_Sha256Final(&sha, transcript)         != 0) {
        fprintf(stderr, "  transcript hash failed\n");
        wc_Sha256Free(&sha);
        memset(ss, 0, sizeof(ss));
        return -1;
    }
    wc_Sha256Free(&sha);

    ret = wc_HKDF(WC_SHA256,
                  ss, KEM_SS_LEN,
                  transcript, sizeof(transcript),        /* salt */
                  (const byte *)HKDF_INFO, HKDF_INFO_LEN,
                  s->key, AEAD_KEY_LEN);

    memset(ss, 0, sizeof(ss));

    if (ret != 0) {
        fprintf(stderr, "  HKDF failed: %d\n", ret);
        return -1;
    }

    /* The private key has done its one job. Drop it now: holding it any
     * longer only widens the window in which it could be compromised. */
    wc_MlKemKey_Free(s->kem);
    s->kem = NULL;

    s->have_key = 1;
    hexdump("    session key   ", s->key, AEAD_KEY_LEN);
    printf("  key agreement complete\n");
    return 0;
}

/* Decrypt and authenticate an application message. */
static int handle_data(struct session *s, const uint8_t *p, uint16_t len)
{
    if (!s->have_key) {
        fprintf(stderr, "  data before key agreement, dropped\n");
        return -1;
    }
    if (len <= DATA_OVERHEAD) {
        fprintf(stderr, "  data frame too short (%u bytes)\n", len);
        return -1;
    }

    uint64_t counter = 0;
    for (int i = 0; i < 8; i++)
        counter = (counter << 8) | p[i];

    /*
     * Replay / reorder check. The counter is strictly increasing at the
     * sender, so anything not greater than the highest already accepted is
     * either a replay or a duplicate delivered by the network, and is
     * discarded before any cryptographic work is done.
     */
    if (s->seen_data && counter <= s->last_c2s) {
        fprintf(stderr, "  counter %llu replays or reorders %llu, dropped\n",
                (unsigned long long)counter,
                (unsigned long long)s->last_c2s);
        return -1;
    }

    uint16_t ct_len = (uint16_t)(len - DATA_OVERHEAD);
    const uint8_t *ct  = p + 8;
    const uint8_t *tag = p + 8 + ct_len;

    uint8_t iv[AEAD_IV_LEN];
    aead_make_iv(iv, DIR_C2S, counter);

    uint8_t pt[MAX_DGRAM];
    Aes aes;
    int ret;

    if (wc_AesInit(&aes, NULL, INVALID_DEVID) != 0) {
        fprintf(stderr, "  wc_AesInit failed\n");
        return -1;
    }
    if (wc_AesGcmSetKey(&aes, s->key, AEAD_KEY_LEN) != 0) {
        fprintf(stderr, "  wc_AesGcmSetKey failed\n");
        wc_AesFree(&aes);
        return -1;
    }

    ret = wc_AesGcmDecrypt(&aes, pt, ct, ct_len,
                           iv, AEAD_IV_LEN,
                           tag, AEAD_TAG_LEN,
                           NULL, 0);
    wc_AesFree(&aes);

    if (ret != 0) {
        /* Tag check failed: the message was altered in flight, or the two
         * sides do not in fact share a key. Either way the plaintext in
         * pt[] is meaningless and must not be used. */
        fprintf(stderr, "  AUTHENTICATION FAILED (%d) - message rejected\n",
                ret);
        memset(pt, 0, sizeof(pt));
        return -1;
    }

    s->last_c2s  = counter;
    s->seen_data = 1;

    printf("  authenticated, counter=%llu, %u bytes\n",
           (unsigned long long)counter, ct_len);
    printf("  plaintext: %.*s\n", (int)ct_len, (char *)pt);

    memset(pt, 0, sizeof(pt));
    return 0;
}

/* ------------------------------------------------------------------ */

int main(void)
{
    int rc = 1;
    WC_RNG rng;
    int rng_ready = 0;
    struct session sess;

    memset(&sess, 0, sizeof(sess));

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
    if (load_identity() != 0) {
        fprintf(stderr, "FATAL: cannot load server identity\n");
        goto out;
    }

    printf("=== PQC IoT server (ML-KEM-768 / ML-DSA-65 / AES-256-GCM) ===\n");
    printf("listening on 0.0.0.0:%d\n\n", SERVER_PORT);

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

        /* Anything not a well-formed frame is discarded before its
         * contents are examined at all. */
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
                printf("  hello failed\n");
            break;

        case MSG_KEM_CT:
            if (handle_kem_ct(&sess, buf + MSG_HDR_LEN, len) != 0)
                printf("  key agreement failed\n");
            break;

        case MSG_DATA:
            if (handle_data(&sess, buf + MSG_HDR_LEN, len) != 0)
                printf("  message rejected\n");
            break;

        default:
            printf("  unexpected message type, dropped\n");
            break;
        }

        printf("\n");
    }

    rc = 0;

out:
    session_reset(&sess);
    if (g_id_ready) wc_MlDsaKey_Free(&g_id_key);
    if (rng_ready)
        wc_FreeRng(&rng);
    close(sock);
    return rc;
}
