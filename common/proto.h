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

#endif /* PROTO_H */
