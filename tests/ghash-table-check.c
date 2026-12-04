/* Checks the table-driven GHASH in src/sslGcm.c against the bitwise reference and
 * the NIST SP 800-38D / McGrew-Viega AES-128 test case 4 tag, using a reference AES.
 *   cc -O2 -DSSL_GCM_BITWISE_REFERENCE -Isrc -o /tmp/ghash-check tests/ghash-table-check.c src/sslGcm.c -lcrypto
 * (any libcrypto with AES_encrypt; on 10.6 the system 0.9.8 works) */
#include "sslGcm.h"
#include <openssl/aes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

void sslGcmBitwiseMult(const uint8_t *X, const uint8_t *Y, uint8_t *out);
static void aesBlock(const uint8_t *in, uint8_t *out, const void *key) { AES_encrypt(in, out, (const AES_KEY *)key); }
static void hex(const char *s, uint8_t *o) { for (size_t i = 0; s[2*i]; i++) sscanf(s + 2*i, "%2hhx", &o[i]); }

/* bitwise GHASH of AAD||C||len, for cross-checking the tag path */
static void ref_ghash(const uint8_t *H, const uint8_t *a, size_t al, const uint8_t *c, size_t cl, uint8_t *S) {
    uint8_t b[16]; memset(S, 0, 16);
    const uint8_t *parts[2] = { a, c }; size_t lens[2] = { al, cl };
    for (int p = 0; p < 2; p++) for (size_t i = 0; i < lens[p]; i += 16) {
        memset(b, 0, 16); memcpy(b, parts[p] + i, lens[p] - i < 16 ? lens[p] - i : 16);
        for (int k = 0; k < 16; k++) S[k] ^= b[k];
        sslGcmBitwiseMult(S, H, S);
    }
    uint64_t ab = (uint64_t)al * 8, cb = (uint64_t)cl * 8;
    for (int i = 0; i < 8; i++) { S[7-i] ^= (uint8_t)(ab >> (8*i)); S[15-i] ^= (uint8_t)(cb >> (8*i)); }
    sslGcmBitwiseMult(S, H, S);
}

int main(void) {
    int fails = 0;
    /* NIST/McGrew-Viega test case 4 (AES-128, 60-byte P, 20-byte A) */
    uint8_t K[16], IV[12], P[60], A[20], C[60], T[16], Cexp[60], Texp[16], back[60];
    hex("feffe9928665731c6d6a8f9467308308", K); hex("cafebabefacedbaddecaf888", IV);
    hex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39", P);
    hex("feedfacedeadbeeffeedfacedeadbeefabaddad2", A);
    hex("42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091", Cexp);
    hex("5bc94fbc3221a5db94fae95ae7121a47", Texp);
    AES_KEY ks; AES_set_encrypt_key(K, 128, &ks);
    sslGcmSeal(aesBlock, &ks, IV, A, 20, P, 60, C, T);
    if (memcmp(C, Cexp, 60) || memcmp(T, Texp, 16)) { puts("FAIL NIST test case 4"); fails++; } else puts("ok   NIST test case 4 (ciphertext + tag)");
    if (sslGcmOpen(aesBlock, &ks, IV, A, 20, C, 60, T, back) || memcmp(back, P, 60)) { puts("FAIL open"); fails++; } else puts("ok   open/verify");
    T[0] ^= 1; if (sslGcmOpen(aesBlock, &ks, IV, A, 20, C, 60, T, back) != -1) { puts("FAIL tampered tag accepted"); fails++; } else puts("ok   tampered tag rejected");

    /* random cross-check: tag from table GHASH == tag from bitwise GHASH */
    srand(12345);
    static uint8_t buf[16384 + 15], out[16384 + 15];
    for (int n = 0; n < 2000; n++) {
        uint8_t key[16], iv[12], aad[13], tag[16], H[16], zero[16] = {0}, S[16], EJ0[16], J0[16];
        for (int i = 0; i < 16; i++) key[i] = rand(); for (int i = 0; i < 12; i++) iv[i] = rand(); for (int i = 0; i < 13; i++) aad[i] = rand();
        size_t len = (size_t)(rand() % (sizeof buf)); for (size_t i = 0; i < len; i++) buf[i] = rand();
        AES_set_encrypt_key(key, 128, &ks);
        sslGcmSeal(aesBlock, &ks, iv, aad, 13, buf, len, out, tag);
        AES_encrypt(zero, H, &ks); memcpy(J0, iv, 12); J0[12] = J0[13] = J0[14] = 0; J0[15] = 1; AES_encrypt(J0, EJ0, &ks);
        ref_ghash(H, aad, 13, out, len, S); for (int i = 0; i < 16; i++) S[i] ^= EJ0[i];
        if (memcmp(S, tag, 16)) { printf("FAIL random case %d (len %zu)\n", n, len); fails++; break; }
    }
    if (!fails) puts("ok   2000 random records: table GHASH tag == bitwise GHASH tag");

    /* throughput: seal 64 MB in 16 KB records */
    uint8_t key[16] = {1}, iv[12] = {2}, aad[13] = {3}, tag[16];
    AES_set_encrypt_key(key, 128, &ks);
    clock_t t0 = clock();
    for (int r = 0; r < 4096; r++) sslGcmSeal(aesBlock, &ks, iv, aad, 13, buf, 16384, out, tag);
    double s = (double)(clock() - t0) / CLOCKS_PER_SEC;
    printf("     seal 64 MB: %.2f s = %.1f MB/s\n", s, 64.0 / s);
    t0 = clock(); uint8_t X[16] = {9}, Hh[16] = {7};
    for (int r = 0; r < 4096 * 1024; r++) sslGcmBitwiseMult(X, Hh, X);
    s = (double)(clock() - t0) / CLOCKS_PER_SEC;
    printf("     bitwise GHASH alone over 64 MB: %.2f s = %.1f MB/s (old code path)\n", s, 64.0 / s);
    printf(fails ? "FAILED\n" : "PASS\n");
    return fails != 0;
}
