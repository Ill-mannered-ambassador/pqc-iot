#ifndef PROTO_H
#define PROTO_H

#include <stdint.h>

/* ------------------------------------------------------------------ */
/* Transport                                                           */
/* ------------------------------------------------------------------ */

#define SERVER_PORT   9000
#define CLIENT_PORT   9001
#define MAX_DGRAM     1500          /* one Ethernet MTU */

/* ------------------------------------------------------------------ */
/* Message framing                                                     */
/*                                                                     */
/*   offset  size  field                                               */
/*   0       1     type                                                */
/*   1       2     payload length, big-endian                          */
/*   3       n     payload                                             */
/*                                                                     */
/* The length field is redundant with the UDP length for a datagram    */
/* transport, but is kept so the same framing survives a move to a     */
/* stream transport, and so a short/truncated datagram is detectable.  */
/* ------------------------------------------------------------------ */

#define MSG_HDR_LEN   3

#define MSG_KEM_PK    0x01          /* server -> client: ML-KEM public key   */
#define MSG_KEM_CT    0x02          /* client -> server: ML-KEM ciphertext   */
#define MSG_DATA      0x03          /* either way: AEAD-protected payload    */
#define MSG_HELLO     0x10          /* client -> server: request a session   */

/* ------------------------------------------------------------------ */
/* ML-KEM-768 (NIST security level 3)                                  */
/*                                                                     */
/* Sizes are fixed by FIPS 203; they are restated here so that both    */
/* sides can size buffers without pulling in wolfSSL headers, and are  */
/* checked against the library's own constants at compile time where   */
/* those constants are available.                                      */
/* ------------------------------------------------------------------ */

#define KEM_PK_LEN    1184
#define KEM_CT_LEN    1088
#define KEM_SS_LEN    32

/* ------------------------------------------------------------------ */
/* AEAD: AES-256-GCM                                                   */
/*                                                                     */
/* Nonce layout (96 bits, as required by GCM):                         */
/*                                                                     */
/*   offset  size  field                                               */
/*   0       4     direction tag                                       */
/*   4       8     message counter, big-endian, starts at 0            */
/*                                                                     */
/* The two directions use distinct tags, so the two sides can never    */
/* emit the same nonce under the same key even though they share one.  */
/* Within a direction the counter is strictly increasing and is never  */
/* reset, and a session is torn down before it could wrap. A fresh     */
/* keypair per session means a fresh key per session, so counters      */
/* always start from a clean state.                                    */
/* ------------------------------------------------------------------ */

#define AEAD_KEY_LEN  32
#define AEAD_IV_LEN   12
#define AEAD_TAG_LEN  16

#define DIR_C2S       0x00000001u   /* client -> server */
#define DIR_S2C       0x00000002u   /* server -> client */

/* HKDF context string: binds derived keys to this protocol and version,
 * so a shared secret from some other protocol cannot yield the same key. */
#define HKDF_INFO     "pqc-iot v1 aes256gcm"
#define HKDF_INFO_LEN 20

/* ------------------------------------------------------------------ */
/* Framing helpers                                                     */
/* ------------------------------------------------------------------ */

/* Write a header into buf (which must have room for MSG_HDR_LEN bytes). */
static inline void msg_put_hdr(uint8_t *buf, uint8_t type, uint16_t len)
{
    buf[0] = type;
    buf[1] = (uint8_t)(len >> 8);
    buf[2] = (uint8_t)(len & 0xff);
}

/* Parse a header. Returns 0 on success, -1 if the datagram is too short
 * or if the declared payload length does not match the bytes received. */
static inline int msg_get_hdr(const uint8_t *buf, uint32_t buf_len,
                              uint8_t *type, uint16_t *len)
{
    if (buf_len < MSG_HDR_LEN)
        return -1;

    uint16_t declared = (uint16_t)((buf[1] << 8) | buf[2]);

    if ((uint32_t)declared + MSG_HDR_LEN != buf_len)
        return -1;

    *type = buf[0];
    *len  = declared;
    return 0;
}

/* Build a 96-bit GCM nonce from a direction tag and a counter. */
static inline void aead_make_iv(uint8_t iv[AEAD_IV_LEN],
                                uint32_t dir, uint64_t counter)
{
    iv[0]  = (uint8_t)(dir >> 24);
    iv[1]  = (uint8_t)(dir >> 16);
    iv[2]  = (uint8_t)(dir >>  8);
    iv[3]  = (uint8_t)(dir);
    iv[4]  = (uint8_t)(counter >> 56);
    iv[5]  = (uint8_t)(counter >> 48);
    iv[6]  = (uint8_t)(counter >> 40);
    iv[7]  = (uint8_t)(counter >> 32);
    iv[8]  = (uint8_t)(counter >> 24);
    iv[9]  = (uint8_t)(counter >> 16);
    iv[10] = (uint8_t)(counter >>  8);
    iv[11] = (uint8_t)(counter);
}
/* =================================================================== */
/* APPEND THESE TO common/proto.h, just before the final #endif        */
/* =================================================================== */

/* ------------------------------------------------------------------ */
/* ML-DSA-65 server authentication (Dilithium level 3)                 */
/*                                                                     */
/* The server holds a long-term ML-DSA keypair. Its public key is      */
/* pinned into the device firmware (server_id.h). Each session the     */
/* server signs its ephemeral ML-KEM public key; the device verifies   */
/* that signature against the pinned key before encapsulating, so a    */
/* man-in-the-middle cannot substitute its own ML-KEM key.             */
/* ------------------------------------------------------------------ */

#define MLDSA_PUB_LEN   1952
#define MLDSA_SIG_LEN   3309

/*
 * The 3309-byte signature does not fit one datagram, so it is sent as
 * MSG_SIG fragments and reassembled by the device.
 *
 * MSG_SIG payload layout:
 *   offset 0   1   fragment index   (0-based)
 *   offset 1   1   fragment count   (total number of fragments)
 *   offset 2   2   total signature length, big-endian
 *   offset 4   n   this fragment's bytes
 *
 * SIG_FRAG_DATA is the max signature bytes per fragment. 1024 keeps each
 * datagram well under the MTU (1024 + 4 header + 3 msg header = 1031),
 * giving ceil(3309/1024) = 4 fragments with comfortable margin.
 */
#define MSG_SIG          0x04

#define SIG_FRAG_HDR     4                       /* index+count+len16 */
#define SIG_FRAG_DATA    1024
#define SIG_FRAG_COUNT   ((MLDSA_SIG_LEN + SIG_FRAG_DATA - 1) / SIG_FRAG_DATA)

/* Write a MSG_SIG fragment's inner header (after the 3-byte MSG_HDR). */
static inline void sig_put_frag_hdr(uint8_t *p, uint8_t idx, uint8_t count,
                                    uint16_t total_len)
{
    p[0] = idx;
    p[1] = count;
    p[2] = (uint8_t)(total_len >> 8);
    p[3] = (uint8_t)(total_len & 0xff);
}

/* Parse a MSG_SIG fragment header. Returns 0 on success. frag_len is the
 * number of signature bytes in this fragment (payload_len - SIG_FRAG_HDR). */
static inline int sig_get_frag_hdr(const uint8_t *p, uint16_t payload_len,
                                   uint8_t *idx, uint8_t *count,
                                   uint16_t *total_len, uint16_t *frag_len)
{
    if (payload_len < SIG_FRAG_HDR)
        return -1;
    *idx       = p[0];
    *count     = p[1];
    *total_len = (uint16_t)((p[2] << 8) | p[3]);
    *frag_len  = (uint16_t)(payload_len - SIG_FRAG_HDR);
    if (*idx >= *count)
        return -1;
    if (*total_len > MLDSA_SIG_LEN)
        return -1;
    return 0;
}
#endif /* PROTO_H */
