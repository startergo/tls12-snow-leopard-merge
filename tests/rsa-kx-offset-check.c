/*
 * tests/rsa-kx-offset-check.c — on-target check of the rsa_st n/e offsets used
 * by the libcrypto RSA key-exchange fallback in SSLEncodeRSAKeyExchange
 * (libsecurity_ssl-55002/lib/sslKeyExchange.c).
 *
 * The framework has no OpenSSL headers and stores BIGNUMs *n / *e into the
 * RSA object it gets from RSA_new() at offsets derived from a mirror of
 * OpenSSL 0.9.8's struct rsa_st head. Those offsets are per-architecture
 * (x86_64: 32/40, i386: 16/20); the previously hard-coded x86_64 values made
 * every i386 RSA-key-exchange handshake crash in BN_num_bits (SIGBUS at 0x4).
 *
 * Using the real /usr/lib/libcrypto.0.9.8.dylib via dlsym (like the framework):
 *   1. read path  : RSA_generate_key -> fetch n/e through the mirror offsets ->
 *                   BN_num_bits(n) must equal the requested modulus size and
 *                   BN_num_bits(e) 17 (a NULL here means the offsets are wrong)
 *   2. write path : BN_bin2bn -> store at the mirror offsets -> RSA_public_encrypt
 *                   must return exactly the modulus size in bytes, which is the
 *                   check SSLEncodeRSAKeyExchange applies
 *
 * Build & run on 10.6.8, once per architecture:
 *   gcc -arch x86_64 -mmacosx-version-min=10.6 -std=gnu99 -O2 \
 *       -o rsa-kx-offset-check.x86_64 tests/rsa-kx-offset-check.c
 *   gcc -arch i386   -mmacosx-version-min=10.6 -std=gnu99 -O2 \
 *       -o rsa-kx-offset-check.i386 tests/rsa-kx-offset-check.c
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include <stdint.h>
#include <dlfcn.h>

#define LIBCRYPTO_PATH   "/usr/lib/libcrypto.0.9.8.dylib"
#define RSA_PKCS1_PADDING 1

/* Mirror of OpenSSL 0.9.8 struct rsa_st's head; keep in sync with the one in
 * sslKeyExchange.c. */
struct tls12_rsa_st_098 {
    int         pad;
    long        version;
    const void *meth;
    void       *engine;
    void       *n;
    void       *e;
};
#define RSA_OFFSET_N  offsetof(struct tls12_rsa_st_098, n)
#define RSA_OFFSET_E  offsetof(struct tls12_rsa_st_098, e)

typedef void *(*RSA_generate_key_fn)(int bits, unsigned long e, void *cb, void *uarg);
typedef void  (*RSA_free_fn)(void *rsa);
typedef void *(*RSA_new_fn)(void);
typedef int   (*BN_num_bits_fn)(const void *a);
typedef int   (*BN_bn2bin_fn)(const void *a, unsigned char *to);
typedef void *(*BN_bin2bn_fn)(const unsigned char *s, int len, void *ret);
typedef void  (*BN_free_fn)(void *a);
typedef int   (*RSA_public_encrypt_fn)(int flen, const unsigned char *from,
                                       unsigned char *to, void *rsa, int padding);

#if defined(__x86_64__)
static const char *arch_name = "x86_64";
#elif defined(__i386__)
static const char *arch_name = "i386";
#else
static const char *arch_name = "other";
#endif

int main(void)
{
    void *h = dlopen(LIBCRYPTO_PATH, RTLD_LAZY);
    if (!h) {
        printf("FAIL dlopen %s: %s\n", LIBCRYPTO_PATH, dlerror());
        return 1;
    }
    RSA_generate_key_fn  pGen     = (RSA_generate_key_fn)dlsym(h, "RSA_generate_key");
    RSA_free_fn          pRSAFree = (RSA_free_fn)dlsym(h, "RSA_free");
    RSA_new_fn           pRSANew  = (RSA_new_fn)dlsym(h, "RSA_new");
    BN_num_bits_fn       pBits    = (BN_num_bits_fn)dlsym(h, "BN_num_bits");
    BN_bn2bin_fn         pBn2bin  = (BN_bn2bin_fn)dlsym(h, "BN_bn2bin");
    BN_bin2bn_fn         pBin2bn  = (BN_bin2bn_fn)dlsym(h, "BN_bin2bn");
    BN_free_fn           pBNFree  = (BN_free_fn)dlsym(h, "BN_free");
    RSA_public_encrypt_fn pEnc    = (RSA_public_encrypt_fn)dlsym(h, "RSA_public_encrypt");
    if (!pGen || !pRSAFree || !pRSANew || !pBits || !pBn2bin || !pBin2bn || !pBNFree || !pEnc) {
        printf("FAIL missing libcrypto symbol(s)\n");
        return 1;
    }

    int fails = 0;
    const int bits = 2048;
    const int modLen = (bits + 7) / 8;
    printf("arch=%s mirror offsets: n=%lu e=%lu\n", arch_name,
           (unsigned long)RSA_OFFSET_N, (unsigned long)RSA_OFFSET_E);

    /* 1. read path: a key libcrypto built itself, read through our offsets */
    void *rsa = pGen(bits, 65537, NULL, NULL);
    if (!rsa) {
        printf("FAIL RSA_generate_key\n");
        return 1;
    }
    void *n = *(void **)((char *)rsa + RSA_OFFSET_N);
    void *e = *(void **)((char *)rsa + RSA_OFFSET_E);
    unsigned char *mod = (unsigned char *)malloc((size_t)modLen);
    unsigned char exp[8];
    int expLen = 0;
    if (!n || !e) {
        printf("FAIL read path: n=%p e=%p through the mirror offsets (NULL = wrong offsets; "
               "the framework would crash in BN_num_bits)\n", n, e);
        fails++;
    } else if (pBits(n) != bits || pBits(e) != 17) {
        printf("FAIL read path: BN_num_bits(n)=%d (want %d), BN_num_bits(e)=%d (want 17)\n",
               pBits(n), bits, pBits(e));
        fails++;
    } else if (!mod) {
        printf("FAIL malloc\n");
        fails++;
    } else {
        pBn2bin(n, mod);
        expLen = (pBits(e) + 7) / 8;
        pBn2bin(e, exp);
        printf("ok   read path: %d-bit modulus and exponent reachable at the mirror offsets\n",
               pBits(n));
    }
    pRSAFree(rsa);

    /* 2. write path: exactly what SSLEncodeRSAKeyExchange does with them */
    if (!fails) {
        void *rsa2 = pRSANew();
        void *bn_n = rsa2 ? pBin2bn(mod, modLen, NULL) : NULL;
        void *bn_e = bn_n ? pBin2bn(exp, expLen, NULL) : NULL;
        if (!rsa2 || !bn_n || !bn_e) {
            printf("FAIL write path: RSA_new/BN_bin2bn returned NULL\n");
            fails++;
        } else {
            *(void **)((char *)rsa2 + RSA_OFFSET_N) = bn_n;
            *(void **)((char *)rsa2 + RSA_OFFSET_E) = bn_e;
            unsigned char from[48], to[512];
            memset(from, 0x42, sizeof(from));
            int rc = pEnc((int)sizeof(from), from, to, rsa2, RSA_PKCS1_PADDING);
            if (rc == modLen) {
                printf("ok   write path: RSA_public_encrypt returned %d (= modulus bytes)\n", rc);
            } else {
                printf("FAIL write path: RSA_public_encrypt returned %d (want %d)\n", rc, modLen);
                fails++;
            }
            /* same teardown as the framework: detach before RSA_free */
            *(void **)((char *)rsa2 + RSA_OFFSET_N) = NULL;
            *(void **)((char *)rsa2 + RSA_OFFSET_E) = NULL;
        }
        if (bn_n) pBNFree(bn_n);
        if (bn_e) pBNFree(bn_e);
        if (rsa2) pRSAFree(rsa2);
    }
    free(mod);

    printf(fails ? "FAILED (%d)\n" : "PASS\n", fails);
    return fails != 0;
}
