/*
 * PQC IoT demo - client firmware (bare-metal RISC-V, LiteX/VexRiscv).
 *
 * Session flow, as the constrained device sees it:
 *
 *   1. HELLO           ->  server
 *   2.                 <-  server public key (ML-KEM-768, 1184 B)
 *   3. encapsulate against that key -> (ciphertext, shared secret)
 *   4. ciphertext      ->  server            (1088 B)
 *   5. HKDF(shared secret) -> AES-256 key, both sides independently
 *   6. AES-256-GCM protected message -> server
 *
 * The device never generates a KEM keypair: it only encapsulates, which is
 * the cheaper half of the operation and the appropriate role for the
 * constrained end of the link.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include <libliteeth/udp.h>
#include <irq.h>
#include <libbase/uart.h>
#include <libbase/console.h>
#include <generated/csr.h>

#include <wolfssl/wolfcrypt/user_settings.h>
#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/wc_mlkem.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/hmac.h>
#include <wolfssl/wolfcrypt/aes.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include "proto.h"

#ifdef min
#undef min
#endif
#ifdef max
#undef max
#endif

/* ------------------------------------------------------------------ */
/* wolfSSL platform stubs                                              */
/* ------------------------------------------------------------------ */

#include <wolfssl/wolfcrypt/types.h>

/*
 * KNOWN LIMITATION: the simulated SoC exposes no entropy source, so this
 * returns a fixed sequence. Every boot therefore produces identical
 * "random" values, which means the encapsulation randomness is fully
 * predictable and the resulting session key offers no real secrecy.
 *
 * This is adequate to demonstrate protocol correctness and is retained so
 * runs are reproducible, but it must be replaced by a hardware TRNG (or a
 * ring-oscillator entropy core added to the SoC) before the design could
 * be considered secure. See the report for discussion.
 */
int CustomRngGenerateBlock(byte *output, word32 sz)
{
    for (word32 i = 0; i < sz; i++)
        output[i] = (byte)(i * 37 + 123);
    return 0;
}

#include <sys/time.h>
#include <time.h>

/* No RTC on this SoC; nothing in the MVP path depends on wall-clock time. */
int gettimeofday(struct timeval *tv, void *tz)
{
    (void)tz;
    if (tv) {
        tv->tv_sec  = 0;
        tv->tv_usec = 0;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* UDP receive path                                                    */
/*                                                                     */
/* liteeth is poll-driven: udp_service() drains the MAC's receive slots */
/* and invokes the registered callback from inside that call. The       */
/* callback therefore does the minimum possible - copy the payload out  */
/* of the driver's buffer and raise a flag - and all real work happens  */
/* in the main loop. The flag and length are volatile because they are  */
/* written in the callback and read in the polling loop.                */
/* ------------------------------------------------------------------ */

static volatile int      rx_ready = 0;
static volatile uint32_t rx_len   = 0;
static uint8_t           rx_buf[MAX_DGRAM];

static void udp_rx_cb(uint32_t src_ip, uint16_t src_port, uint16_t dst_port,
                      void *data, uint32_t length)
{
    (void)src_ip;
    (void)src_port;

    if (dst_port != CLIENT_PORT)
        return;                      /* not ours */

    if (length > sizeof(rx_buf))
        return;                      /* never write past the buffer */

    if (rx_ready)
        return;                      /* previous frame not consumed yet */

    memcpy(rx_buf, data, length);
    rx_len   = length;
    rx_ready = 1;
}

/*
 * Poll until a well-formed frame of the expected type arrives, or until
 * the iteration budget is exhausted. Returns the payload length on
 * success, or -1 on timeout / malformed frame / wrong type.
 *
 * The budget is an iteration count rather than a wall-clock timeout
 * because the SoC runs at 1 MHz under simulation and has no calibrated
 * timer in this build; it only needs to be large enough that a reply from
 * the host cannot be missed, and finite so a lost datagram cannot hang
 * the device forever.
 */
static int wait_for_frame(uint8_t expect_type, uint8_t *payload,
                          uint16_t payload_cap, uint32_t budget)
{
    for (uint32_t i = 0; i < budget; i++) {
        udp_service();

        if (!rx_ready)
            continue;

        uint8_t  type;
        uint16_t len;
        int      rc = msg_get_hdr(rx_buf, rx_len, &type, &len);

        if (rc != 0) {
            printf("  rx: malformed frame (%u bytes), dropped\n",
                   (unsigned)rx_len);
            rx_ready = 0;
            continue;
        }

        if (type != expect_type) {
            printf("  rx: unexpected type 0x%02x, dropped\n", type);
            rx_ready = 0;
            continue;
        }

        if (len > payload_cap) {
            printf("  rx: payload %u exceeds capacity %u\n", len, payload_cap);
            rx_ready = 0;
            return -1;
        }

        memcpy(payload, rx_buf + MSG_HDR_LEN, len);
        rx_ready = 0;
        return (int)len;
    }

    return -1;
}

/* ------------------------------------------------------------------ */

static void hexdump(const char *label, const uint8_t *p, unsigned n)
{
    printf("%s:", label);
    for (unsigned i = 0; i < n; i++)
        printf("%02x", p[i]);
    printf("\n");
}

static const uint8_t my_mac[6] = {0x10, 0xe2, 0xd5, 0x00, 0x00, 0x00};

WC_RNG global_rng;

int main(void)
{
#ifdef CONFIG_CPU_HAS_INTERRUPT
    irq_setmask(0);
    irq_setie(1);
#endif
    uart_init();

    printf("\n=== PQC IoT client (ML-KEM-768 / AES-256-GCM) ===\n");

    int ret;

    if (wc_InitRng(&global_rng) != 0) {
        printf("FATAL: wc_InitRng failed\n");
        return 1;
    }

    /* ---------------- network bring-up ---------------- */

    printf("[net] eth_init...\n");
    eth_init();
    udp_start(my_mac, IPTOINT(192, 168, 1, 50));
    udp_set_callback(udp_rx_cb);

    if (udp_arp_resolve(IPTOINT(192, 168, 1, 100)) == 0) {
        printf("FATAL: ARP resolution failed\n");
        return 1;
    }
    printf("[net] link up, server resolved\n");

    /* ---------------- step 1: HELLO ---------------- */

    uint8_t *tx = udp_get_tx_buffer();
    msg_put_hdr(tx, MSG_HELLO, 0);
    if (udp_send(CLIENT_PORT, SERVER_PORT, MSG_HDR_LEN) == 0) {
        printf("FATAL: sending HELLO failed\n");
        return 1;
    }
    printf("[1] HELLO sent\n");

    /* ---------------- step 2: receive public key ---------------- */

    static uint8_t pk[KEM_PK_LEN];

    int n = wait_for_frame(MSG_KEM_PK, pk, sizeof(pk), 2000000);
    if (n != KEM_PK_LEN) {
        printf("FATAL: expected %d byte public key, got %d\n", KEM_PK_LEN, n);
        return 1;
    }
    printf("[2] public key received (%d bytes)\n", n);
    hexdump("    pk[0..15] ", pk, 16);

    /* ---------------- step 3: encapsulate ---------------- */

    MlKemKey *kem = wc_MlKemKey_New(WC_ML_KEM_768, NULL, INVALID_DEVID);
    if (kem == NULL) {
        printf("FATAL: wc_MlKemKey_New failed\n");
        return 1;
    }

    ret = wc_MlKemKey_DecodePublicKey(kem, pk, KEM_PK_LEN);
    if (ret != 0) {
        printf("FATAL: DecodePublicKey failed: %d\n", ret);
        wc_MlKemKey_Free(kem);
        return 1;
    }

    static uint8_t ct[KEM_CT_LEN];
    uint8_t ss[KEM_SS_LEN];

    ret = wc_MlKemKey_Encapsulate(kem, ct, ss, &global_rng);
    wc_MlKemKey_Free(kem);          /* public key no longer needed */

    if (ret != 0) {
        printf("FATAL: Encapsulate failed: %d\n", ret);
        return 1;
    }
    printf("[3] encapsulated, ciphertext %d bytes\n", KEM_CT_LEN);
    hexdump("    shared secret ", ss, KEM_SS_LEN);

    /* ---------------- step 4: send ciphertext ---------------- */

    tx = udp_get_tx_buffer();
    msg_put_hdr(tx, MSG_KEM_CT, KEM_CT_LEN);
    memcpy(tx + MSG_HDR_LEN, ct, KEM_CT_LEN);

    if (udp_send(CLIENT_PORT, SERVER_PORT, MSG_HDR_LEN + KEM_CT_LEN) == 0) {
        printf("FATAL: sending ciphertext failed\n");
        return 1;
    }
    printf("[4] ciphertext sent\n");

    /* ---------------- step 5: derive the AEAD key ---------------- */

    /*
     * The raw KEM output is never used as a key directly. HKDF-Expand with
     * a protocol-specific info string binds the derived key to this
     * protocol and version, so the same shared secret used under a
     * different protocol cannot produce the same key.
     */
    uint8_t key[AEAD_KEY_LEN];

    uint8_t transcript[WC_SHA256_DIGEST_SIZE];
    wc_Sha256 sha;

    if (wc_InitSha256(&sha) != 0 ||
        wc_Sha256Update(&sha, pk, KEM_PK_LEN) != 0 ||
        wc_Sha256Update(&sha, ct, KEM_CT_LEN) != 0 ||
        wc_Sha256Final(&sha, transcript)      != 0) {
        printf("FATAL: transcript hash failed\n");
        return 1;
    }
    wc_Sha256Free(&sha);

    ret = wc_HKDF(WC_SHA256,
                  ss, KEM_SS_LEN,
                  transcript, sizeof(transcript),
                  (const byte *)HKDF_INFO, HKDF_INFO_LEN,
                  key, AEAD_KEY_LEN);
    /* The shared secret has served its purpose; do not leave it in RAM. */
    memset(ss, 0, sizeof(ss));

    if (ret != 0) {
        printf("FATAL: HKDF failed: %d\n", ret);
        return 1;
    }
    printf("[5] session key derived\n");
    hexdump("    key ", key, AEAD_KEY_LEN);

    /* ---------------- step 6: send an encrypted message ---------------- */

    /*
     * MSG_DATA payload layout:
     *   0   8   message counter, big-endian
     *   8   n   ciphertext
     *   8+n 16  GCM authentication tag
     *
     * The counter travels with the message so the receiver can rebuild the
     * nonce; it is authenticated implicitly because any change to it makes
     * the tag check fail.
     */
    const char *plaintext = "sensor: temp=23.4C humidity=41%";
    const uint16_t pt_len = (uint16_t)strlen(plaintext);

    static uint64_t c2s_counter = 0;

    uint8_t iv[AEAD_IV_LEN];
    aead_make_iv(iv, DIR_C2S, c2s_counter);

    Aes aes;
    if (wc_AesInit(&aes, NULL, INVALID_DEVID) != 0) {
        printf("FATAL: wc_AesInit failed\n");
        return 1;
    }
    if (wc_AesGcmSetKey(&aes, key, AEAD_KEY_LEN) != 0) {
        printf("FATAL: wc_AesGcmSetKey failed\n");
        wc_AesFree(&aes);
        return 1;
    }

    tx = udp_get_tx_buffer();
    uint8_t *payload = tx + MSG_HDR_LEN;

    /* counter, big-endian */
    for (int i = 0; i < 8; i++)
        payload[i] = (uint8_t)(c2s_counter >> (56 - 8 * i));

    ret = wc_AesGcmEncrypt(&aes,
                           payload + 8,                      /* out  */
                           (const byte *)plaintext, pt_len,  /* in   */
                           iv, AEAD_IV_LEN,
                           payload + 8 + pt_len, AEAD_TAG_LEN,
                           NULL, 0);                         /* no AAD */
    wc_AesFree(&aes);

    if (ret != 0) {
        printf("FATAL: AES-GCM encrypt failed: %d\n", ret);
        return 1;
    }
    /* TAMPER TEST - flips one ciphertext bit to demonstrate that the GCM
     * tag check catches modification in flight. REMOVE after capturing. */

    uint16_t data_len = (uint16_t)(8 + pt_len + AEAD_TAG_LEN);
    msg_put_hdr(tx, MSG_DATA, data_len);

    if (udp_send(CLIENT_PORT, SERVER_PORT, MSG_HDR_LEN + data_len) == 0) {
        printf("FATAL: sending data failed\n");
        return 1;
    }

    c2s_counter++;   /* never reused under this key */

    printf("[6] encrypted message sent (%u plaintext bytes)\n", pt_len);
    printf("    plaintext was: %s\n", plaintext);

    /* Wipe the session key before idling. */
    memset(key, 0, sizeof(key));

    printf("=== session complete ===\n");

    /* Keep servicing the stack so ARP/ICMP stay answerable. */
    for (;;)
        udp_service();

    return 0;
}
