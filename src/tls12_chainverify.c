/*
 * tls12_chainverify.c
 *
 * libcrypto-based X.509 chain verification fallback for Snow Leopard.
 *
 * WHY: Snow Leopard's CSSM x509 TP (SecTrustEvaluate) cannot parse EC/ECDSA
 * leaf certificates (id-ecPublicKey). Modern sites (google, youtube, and most
 * of the web today) present EC (P-256) leaf certs, so SecTrustEvaluate returns
 * CSSMERR_TP_INVALID_CERTIFICATE (0x80012115) and the handshake fails with
 * errSSLXCertChainInvalid (-9807) -- for EVERY app, since this is the system
 * framework. RSA-leaf sites (apple.com) work; EC-leaf sites do not.
 *
 * This is the SAME class of CSSM-EC limitation already worked around for ECDHE
 * key exchange and ECDSA ServerKeyExchange verification (see sslKeyExchange.c,
 * sslVerifyTLS12ECDSA), which offload to libcrypto via dlsym. This file extends
 * that pattern to full chain trust evaluation: when the CSSM TP returns
 * CSSMERR_TP_INVALID_CERTIFICATE, we re-verify the chain with libcrypto's
 * X509_STORE / X509_verify_cert, which handles EC certs correctly.
 *
 * Anchors come from a PEM bundle at ANCHOR_BUNDLE (built at install time from
 * the 212 SystemRootCertificates roots plus any modern roots such as GTS R1).
 * Using a file bundle avoids any runtime keychain / ocspd RPC (which can hang).
 *
 * SECURITY: This does not weaken validation. libcrypto's X509_verify_cert does
 * full signature + validity-period + chain-to-trusted-anchor checking
 * independently; we additionally enforce hostname/IP identity (SAN dNSName
 * wildcard-aware for DNS hosts, SAN iPAddress for IPv4/IPv6 literals) against
 * ctx->peerDomainName. A chain that is genuinely invalid still fails.
 * We only substitute a *working* validator (libcrypto, EC-capable) for the
 * *broken* one (CSSM TP, EC-incapable) for the single specific error the TP
 * raises when it cannot parse a modern cert.
 *
 * All libcrypto entry points are resolved via dlsym from 0.9.8, matching the
 * existing sslVerifyTLS12ECDSA approach (no link-time dependency on libcrypto).
 */

#include "sslContext.h"
#include "sslDebug.h"
#include <dlfcn.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <ctype.h>
#include <pthread.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netdb.h>

#define LIBCRYPTO_PATH   "/usr/lib/libcrypto.0.9.8.dylib"
#define ANCHOR_BUNDLE    "/usr/local/SecurityPieces/ssl_anchors.pem"

/* ---- libcrypto function typedefs (opaque void* handles; we never deref) ---- */
typedef void *(*d2i_X509_fn)(void **px, const unsigned char **in, long len);
typedef void  (*add_all_algorithms_fn)(void);
typedef void  (*X509_free_fn)(void *x);
typedef void *(*X509_STORE_new_fn)(void);
typedef void  (*X509_STORE_free_fn)(void *store);
typedef int   (*X509_STORE_add_cert_fn)(void *store, void *x);
typedef void *(*X509_STORE_CTX_new_fn)(void);
typedef void  (*X509_STORE_CTX_free_fn)(void *ctx);
typedef int   (*X509_STORE_CTX_init_fn)(void *ctx, void *store, void *x509, void *chain);
typedef int   (*X509_verify_cert_fn)(void *ctx);
typedef int   (*X509_STORE_CTX_get_error_fn)(void *ctx);
typedef int   (*X509_STORE_CTX_get_error_depth_fn)(void *ctx);

/* STACK_OF(X509) as an opaque OPENSSL_STACK via the generic sk_* API (0.9.8). */
typedef void *(*sk_new_null_fn)(void);
typedef int   (*sk_push_fn)(void *st, void *data);
typedef void  (*sk_free_fn)(void *st);
/* sk_num_fn / sk_value_fn are declared with the SAN helpers further down */
/* built-chain inspection (anchoring diagnostics + issuer-edge recording) */
typedef void *(*X509_STORE_CTX_get_chain_fn)(void *ctx);

/* PEM anchor loading: BIO + PEM_read_bio_X509 */
typedef void *(*BIO_new_file_fn)(const char *filename, const char *mode);
typedef void  (*BIO_free_fn)(void *bio);
typedef void *(*PEM_read_bio_X509_fn)(void *bio, void **x, void *cb, void *u);

/* Name/SAN access for hostname check */
typedef void *(*X509_get_ext_d2i_fn)(void *x, int nid, int *crit, int *idx);
typedef int   (*sk_num_fn)(const void *st);
typedef void *(*sk_value_fn)(const void *st, int i);
typedef void  (*GENERAL_NAMES_free_fn)(void *gens);

/* We avoid needing GENERAL_NAME struct layout by using the ASN1 string via a
 * minimal accessor path. To keep this robust across the 0.9.8 headers actually
 * present, hostname matching is done with a light manual approach: we pull the
 * subjectAltName extension DER and scan for dNSName (tag 0x82) entries. This
 * needs only d2i of the raw extension, so we fetch it as an octet blob.
 *
 * Simpler + safe: use X509_NAME (subject CN) as a fallback and the raw SAN DER
 * scan for dNSName. Implemented below without struct derefs.
 */

/* subjectAltName raw DER retrieval via X509_get_ext + X509_EXTENSION_get_data */
typedef int   (*X509_get_ext_by_NID_fn)(void *x, int nid, int lastpos);
typedef void *(*X509_get_ext_fn)(void *x, int loc);
typedef void *(*X509_EXTENSION_get_data_fn)(void *ex);
/* ASN1_STRING (== ASN1_OCTET_STRING) data/length accessors */
typedef unsigned char *(*ASN1_STRING_data_fn)(void *x);
typedef int   (*ASN1_STRING_length_fn)(void *x);

/* OpenSSL 0.9.8 multi-threading setup -- without locking + id callbacks,
 * concurrent calls into libcrypto race in OBJ_NAME_add, X509_STORE, the SSL
 * session cache, etc. The crash signature is a double-free in OBJ_NAME_add
 * reached via OpenSSL_add_all_digests -> EVP_add_digest when two threads
 * init simultaneously. */
typedef int           (*crypto_num_locks_fn)(void);
typedef void          (*crypto_set_locking_callback_fn)(void (*cb)(int, int, const char *, int));
typedef void          (*crypto_set_id_callback_fn)(unsigned long (*cb)(void));
typedef void        *(*crypto_get_locking_callback_fn)(void);
#define TLS12_CRYPTO_LOCK 0x01  /* matches openssl/crypto.h CRYPTO_LOCK */

#ifndef NID_subject_alt_name
#define NID_subject_alt_name 85
#endif

/* Process-wide libcrypto init state. SINGLE pthread_once for the whole
 * Security.framework -- not per-file. tls12_trusteval.c calls
 * tls12_libcrypto_handle() (defined below) instead of running its own init,
 * because per-file pthread_once controls do not prevent cross-file concurrent
 * init (cubic PR #5 P0): two threads entering the SecTrust and SSL paths
 * simultaneously could each trigger their own file's once, both running
 * OpenSSL_add_all_digests concurrently, racing in OBJ_NAME_add -> the
 * original SIGABRT. Single once eliminates that.
 *
 * Mutex arrays are leaked at process exit -- acceptable for process-lifetime
 * state. */
static pthread_once_t      g_libcrypto_once = PTHREAD_ONCE_INIT;
static void               *g_libcrypto_h    = NULL;
static int                 g_libcrypto_ok   = 0;  /* set ONLY if locks installed */
static pthread_mutex_t    *g_openssl_locks  = NULL;
static int                 g_openssl_nlocks = 0;

static void tls12_openssl_locking_cb(int mode, int n, const char *file, int line) {
    if (!g_openssl_locks) return;
    if (mode & TLS12_CRYPTO_LOCK) pthread_mutex_lock(&g_openssl_locks[n]);
    else                          pthread_mutex_unlock(&g_openssl_locks[n]);
}

static unsigned long tls12_openssl_thread_id_cb(void) {
    return (unsigned long)pthread_self();
}

static void tls12_init_libcrypto_once(void) {
    g_libcrypto_h = dlopen(LIBCRYPTO_PATH, RTLD_LAZY);
    if (!g_libcrypto_h) return;

    /* Install 0.9.8's required multi-threading callbacks BEFORE any other
     * libcrypto call. cubic PR #5 P1: the previous order (register algos
     * first, then install cb) left a window where OpenSSL_add_all_digests
     * mutated the algorithm registry while another thread could enter
     * libcrypto unlocked. Installing cb first means the registry mutation
     * happens under the lock. */
    crypto_num_locks_fn            pNumLocks = (crypto_num_locks_fn)          dlsym(g_libcrypto_h, "CRYPTO_num_locks");
    crypto_set_locking_callback_fn pSetLock  = (crypto_set_locking_callback_fn)dlsym(g_libcrypto_h, "CRYPTO_set_locking_callback");
    crypto_set_id_callback_fn      pSetId    = (crypto_set_id_callback_fn)    dlsym(g_libcrypto_h, "CRYPTO_set_id_callback");
    crypto_get_locking_callback_fn pGetLock  = (crypto_get_locking_callback_fn)dlsym(g_libcrypto_h, "CRYPTO_get_locking_callback");
    if (pNumLocks && pSetLock && pSetId && pGetLock) {
        void *existing_cb = pGetLock();
        if (existing_cb != NULL) {
            /* cubic PR #5 P1: another library (Python ssl, etc.) already
             * installed a cb. libcrypto IS thread-safe via their cb; we
             * don't need our own. Mark OK; skip our install. */
            g_libcrypto_ok = 1;
        } else {
            /* No cb installed; install ours. */
            g_openssl_nlocks = pNumLocks();
            if (g_openssl_nlocks > 0) {
                g_openssl_locks = (pthread_mutex_t *)calloc((size_t)g_openssl_nlocks, sizeof(pthread_mutex_t));
                if (g_openssl_locks) {
                    /* cubic PR #5 P2: check each pthread_mutex_init result;
                     * if any fails, roll back what we already initialized,
                     * free the array, and bail without installing the cb. */
                    int i;
                    int init_ok = 1;
                    for (i = 0; i < g_openssl_nlocks; i++) {
                        if (pthread_mutex_init(&g_openssl_locks[i], NULL) != 0) {
                            init_ok = 0;
                            while (i > 0) pthread_mutex_destroy(&g_openssl_locks[--i]);
                            free(g_openssl_locks);
                            g_openssl_locks = NULL;
                            break;
                        }
                    }
                    if (init_ok) {
                        pSetLock(tls12_openssl_locking_cb);
                        pSetId(tls12_openssl_thread_id_cb);
                        g_libcrypto_ok = 1;
                    }
                }
            }
        }
    }

    /* Register digests/algorithms. Runs under the just-installed lock if
     * another thread enters libcrypto concurrently. The openssl CLI does
     * this at startup; a libcrypto loaded via dlopen does not, so we must.
     * If cb install was skipped or failed AND we marked OK based on an
     * existing cb, this still runs unlocked from our perspective but the
     * existing cb (whoever installed it) protects libcrypto globally. */
    add_all_algorithms_fn pAddAll =
        (add_all_algorithms_fn)dlsym(g_libcrypto_h, "OpenSSL_add_all_algorithms");
    if (!pAddAll)
        pAddAll = (add_all_algorithms_fn)dlsym(g_libcrypto_h, "OPENSSL_add_all_algorithms_noconf");
    add_all_algorithms_fn pAddDig =
        (add_all_algorithms_fn)dlsym(g_libcrypto_h, "OpenSSL_add_all_digests");
    if (pAddAll) pAddAll();
    if (pAddDig) pAddDig();
}

/* Public accessor: process-wide once-init + return cached handle.
 * Called from tls12TrustEvaluateOpenSSL (libsecurity_keychain archive) and
 * sslVerifyCertChainOpenSSL (this file, libsecurity_ssl archive). The cross-
 * archive reference resolves at Security.framework link time. */
void *tls12_libcrypto_handle(void) {
    pthread_once(&g_libcrypto_once, tls12_init_libcrypto_once);
    if (!g_libcrypto_ok) return NULL;
    return g_libcrypto_h;
}

/* Case-insensitive hostname match with a single leading-wildcard label. */
static int hostname_matches(const char *pattern, size_t plen,
                            const char *host, size_t hlen)
{
    /* exact (case-insensitive) */
    if (plen == hlen) {
        size_t i;
        int eq = 1;
        for (i = 0; i < plen; i++) {
            if (tolower((unsigned char)pattern[i]) !=
                tolower((unsigned char)host[i])) { eq = 0; break; }
        }
        if (eq) return 1;
    }
    /* wildcard: pattern "*.suffix" matches "label.suffix" (one label only) */
    if (plen >= 2 && pattern[0] == '*' && pattern[1] == '.') {
        const char *psuf = pattern + 1;          /* ".suffix" */
        size_t psuflen = plen - 1;
        /* host must have a dot, and its ".<rest>" must equal ".suffix" */
        const char *dot = memchr(host, '.', hlen);
        if (dot) {
            size_t hsuflen = hlen - (size_t)(dot - host);   /* ".rest" */
            if (hsuflen == psuflen) {
                size_t i; int eq = 1;
                for (i = 0; i < psuflen; i++) {
                    if (tolower((unsigned char)psuf[i]) !=
                        tolower((unsigned char)dot[i])) { eq = 0; break; }
                }
                /* also ensure the wildcard label is non-empty and label-safe */
                if (eq && (dot - host) >= 1) return 1;
            }
        }
    }
    return 0;
}

/* Parse a textual IPv4/IPv6 address into its 4/16-byte binary form.
 * Returns address family (AF_INET / AF_INET6) or 0 if `host` is not an IP. */
static int host_to_ip(const char *host, size_t hlen, unsigned char *out, size_t out_sz)
{
    char buf[64];
    struct addrinfo hints, *res = NULL;
    int rc;

    if (hlen == 0 || hlen >= sizeof(buf) || out_sz < 16) return 0;
    memcpy(buf, host, hlen);
    buf[hlen] = '\0';
    /* AI_NUMERICHOST makes getaddrinfo skip DNS lookup for non-IP hosts. */
    memset(&hints, 0, sizeof(hints));
    hints.ai_flags = AI_NUMERICHOST;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    rc = getaddrinfo(buf, NULL, &hints, &res);
    if (rc != 0 || res == NULL) return 0;
    if (res->ai_family == AF_INET && res->ai_addrlen >= (socklen_t)sizeof(struct sockaddr_in)) {
        memcpy(out, &((const struct sockaddr_in *)res->ai_addr)->sin_addr, 4);
    } else if (res->ai_family == AF_INET6 && res->ai_addrlen >= (socklen_t)sizeof(struct sockaddr_in6)) {
        memcpy(out, &((const struct sockaddr_in6 *)res->ai_addr)->sin6_addr, 16);
    } else {
        freeaddrinfo(res);
        return 0;
    }
    rc = res->ai_family;
    freeaddrinfo(res);
    return rc;
}

static int read_der_tlv(const unsigned char *der, int end, int pos,
                        unsigned char *tag_out, int *val_off_out, int *val_len_out)
{
    int len, lenbytes;
    if (pos + 2 > end) return -1;
    *tag_out = der[pos];
    if ((der[pos + 1] & 0x80) == 0) {
        len = der[pos + 1];
        lenbytes = 1;
    } else {
        int nb = der[pos + 1] & 0x7f;
        int k;
        if (nb < 1 || nb > 3 || pos + 2 + nb > end) return -1;
        len = 0;
        for (k = 0; k < nb; k++) len = (len << 8) | der[pos + 2 + k];
        lenbytes = 1 + nb;
    }
    if (len < 0 || pos + 1 + lenbytes + len > end) return -1;
    *val_off_out = pos + 1 + lenbytes;
    *val_len_out = len;
    return 0;
}

/*
 * tls12HostnameLen -- length of a reference identity after removing ONE
 * trailing root-label dot ("s.mzstatic.com." -> "s.mzstatic.com", 15 -> 14).
 *
 * WHY: iTunes 11 connects to its static-content host as the absolute FQDN,
 * i.e. CFNetwork calls SSLSetPeerDomainName(ctx, "s.mzstatic.com.", 15). The
 * root dot is presentation, not part of the DNS name, and every consumer of
 * peerDomainName has to agree on that:
 *   - RFC 6066 server_name carries a DNS hostname. Apple's edge (like most
 *     servers) does not recognise "name." and answers with its default
 *     certificate (images.apple.com) -- exactly as if no SNI had been sent.
 *   - SAN dNSName / iPAddress entries never carry the root dot, so the
 *     hostname check below would reject even the right certificate.
 * Browsers strip the dot for both SNI and certificate matching; this is the
 * same normalization. Only a SOLE trailing dot is removed: a name ending in
 * ".." has an empty label and is malformed, so it is left untouched (and
 * fails closed everywhere) rather than silently rewritten into a different
 * name. Returns 0 for an unusable (empty) name.
 *
 * Shared with sslHandshakeHello.c (ClientHello SNI) and appleCdsa.c (SSL
 * policy ServerName) across the libsecurity_ssl archive link -- same linkage
 * pattern as tls12_libcrypto_handle. Not exported from the framework.
 */
size_t tls12HostnameLen(const char *name, size_t len)
{
    if (!name || len == 0) return 0;
    if (len > 1 && name[len - 1] == '.' && name[len - 2] != '.') len--;
    return len;
}

/*
 * Match a subjectAltName extension's raw DER (GeneralNames ::= SEQUENCE OF
 * GeneralName) against `host`:
 *   - IPv4/IPv6 literals match direct-child iPAddress entries (tag 0x87,
 *     4 or 16 raw bytes).
 *   - DNS hostnames match direct-child dNSName entries (tag 0x82, case-
 *     insensitive with a single leading wildcard).
 * Only direct children of the outer GeneralNames SEQUENCE are inspected;
 * constructed GeneralName forms such as otherName (0xa0) or directoryName
 * (0xa4) are skipped as opaque elements so nested 0x82/0x87 bytes cannot
 * spoof a match. Shared with tls12_trusteval.c across the framework link
 * (same cross-archive linkage pattern as tls12_libcrypto_handle).
 */
int tls12_san_der_matches_host(const unsigned char *der, int derlen,
                               const char *host, size_t hlen)
{
    unsigned char seq_tag;
    int pos, seq_end, seq_len;
    unsigned char ipbuf[16];
    int ipfam;
    size_t iplen = 0;

    if (!der || derlen < 2 || !host || hlen == 0) return 0;

    /* Reference identity: drop one trailing root dot (see tls12HostnameLen).
     * Done before the IP-literal test so "1.1.1.1." is matched as the IPv4
     * address it denotes, against iPAddress SANs only. */
    hlen = tls12HostnameLen(host, hlen);
    if (hlen == 0) return 0;

    /* Unwrap the single outer GeneralNames SEQUENCE (tag 0x30). */
    if (read_der_tlv(der, derlen, 0, &seq_tag, &pos, &seq_len) != 0 ||
        seq_tag != 0x30) {
        return 0;
    }
    seq_end = pos + seq_len;

    ipfam = host_to_ip(host, hlen, ipbuf, sizeof(ipbuf));
    if (ipfam == AF_INET)       iplen = 4;
    else if (ipfam == AF_INET6) iplen = 16;

    /* Walk direct GeneralName children only -- never descend into constructed
     * alternatives (e.g. otherName 0xa0). */
    while (pos < seq_end) {
        unsigned char tag;
        int off, len;
        if (read_der_tlv(der, seq_end, pos, &tag, &off, &len) != 0) {
            return 0;
        }
        if (tag == 0x87 && iplen > 0) {
            if ((size_t)len == iplen && memcmp(der + off, ipbuf, iplen) == 0)
                return 1;
        } else if (tag == 0x82 && iplen == 0) {
            if (len > 0 && hostname_matches((const char *)(der + off), (size_t)len,
                                            host, hlen))
                return 1;
        }
        pos = off + len;
    }
    return 0;
}

/* ------------------------------------------------------------------------
 * ECDSA-SHA2 signature verification, bypassing 0.9.8's ASN1_item_verify.
 *
 * WHY: /usr/lib/libcrypto.0.9.8.dylib KNOWS the ecdsa-with-SHA256/384/512 OIDs
 * (they are in the object table) and it HAS the curves (secp384r1 is listed by
 * `openssl ecparam -list_curves`) and it HAS ECDSA_verify. What it lacks is the
 * signature-OID -> digest binding that ASN1_item_verify() needs:
 *
 *   $ /usr/bin/openssl verify -CAfile anchors.pem -untrusted int.pem leaf.pem
 *   error 7 at 1 depth lookup:certificate signature failure
 *   ASN1_item_verify:unknown message digest algorithm:a_verify.c:152
 *
 * So X509_verify_cert() fails with X509_V_ERR_CERT_SIGNATURE_FAILURE (err 7)
 * on ANY link signed ecdsa-with-SHA256/384/512 -- e.g. cnn.com, whose
 * intermediate (GlobalSign Atlas ECCR5) is ecdsa-with-SHA384 / P-384, and
 * wikipedia.org (ISRG EC hierarchy). RSA links, and EC leaves under an
 * RSA-signed intermediate (google: GTS WR2 is sha256WithRSAEncryption), verify
 * fine -- which is exactly the pass/fail split we measured.
 *
 * FIX: do the ECDSA verification ourselves for those links. The primitives all
 * exist in 0.9.8:
 *   - i2d_X509_CINF        re-encode the TBSCertificate (the signed bytes)
 *   - CC_SHA256/384/512    digest it (CommonCrypto, always present on 10.6)
 *   - X509_get_pubkey +
 *     EVP_PKEY_get1_EC_KEY get the ISSUER's EC key
 *   - ECDSA_verify         verify sig over the digest, no OID lookup involved
 *
 * SECURITY: this is the same cryptographic check X509_verify_cert would do if
 * its OID table were complete -- full ECDSA signature verification over the
 * real TBS bytes with the issuer's public key. Nothing is skipped or assumed;
 * a forged or altered cert still fails. We only replace a lookup table that
 * Apple's 2013-vintage 0.9.8 never had entries for.
 * ---------------------------------------------------------------------- */
#include <CommonCrypto/CommonDigest.h>
#include <stdint.h>

typedef int   (*i2d_X509_CINF_fn)(void *cinf, unsigned char **out);
typedef void *(*X509_get_pubkey_ec_fn)(void *x);
typedef void  (*EVP_PKEY_free_ec_fn)(void *pkey);
typedef void *(*EVP_PKEY_get1_EC_KEY_fn)(void *pkey);
typedef void  (*EC_KEY_free_fn)(void *eckey);
typedef int   (*ECDSA_verify_fn)(int type, const unsigned char *dgst, int dgstlen,
                                 const unsigned char *sig, int siglen, void *eckey);
typedef int   (*OBJ_obj2nid_fn)(const void *obj);
typedef int   (*X509_check_ca_fn)(void *x);
typedef int   (*X509_check_issued_fn)(void *issuer, void *subject);
/* validity-period check: X509_verify_cert may bail at err 7 BEFORE it checks
 * notBefore/notAfter on every cert, so the manual ECDSA path must check dates
 * itself or it would be weaker than the validator it stands in for. */
typedef void *(*X509_get_notBefore_fn)(void *x);
typedef void *(*X509_get_notAfter_fn)(void *x);
typedef int   (*X509_cmp_current_time_fn)(const void *asn1time);

#ifndef NID_ecdsa_with_SHA256
#define NID_ecdsa_with_SHA256 794
#endif
#ifndef NID_ecdsa_with_SHA384
#define NID_ecdsa_with_SHA384 795
#endif
#ifndef NID_ecdsa_with_SHA512
#define NID_ecdsa_with_SHA512 796
#endif
#ifndef NID_ecdsa_with_SHA224
#define NID_ecdsa_with_SHA224 793
#endif

/*
 * X509 struct layout for 0.9.8 -- we need cert_info (TBS), sig_alg and
 * signature. Rather than depend on the full struct, mirror the first three
 * members, which have been stable across the whole 0.9.x line:
 *
 *   struct x509_st {
 *       X509_CINF *cert_info;
 *       X509_ALGOR *sig_alg;
 *       ASN1_BIT_STRING *signature;
 *       ...
 *   };
 *   struct X509_algor_st { ASN1_OBJECT *algorithm; ASN1_TYPE *parameter; };
 */
struct tls12_x509_head { void *cert_info; void *sig_alg; void *signature; };
struct tls12_algor     { void *algorithm; void *parameter; };

/*
 * X509_CINF layout (0.9.8), enough to reach ->validity:
 *   struct x509_cinf_st {
 *       ASN1_INTEGER *version;
 *       ASN1_INTEGER *serialNumber;
 *       X509_ALGOR *signature;
 *       X509_NAME *issuer;
 *       X509_VAL *validity;      <- 5th member
 *       ...
 *   };
 *   struct X509_val_st { ASN1_TIME *notBefore; ASN1_TIME *notAfter; };
 *
 * X509_get_notBefore/notAfter are MACROS in 0.9.8 (x->cert_info->validity->...)
 * so they cannot be dlsym'd; we walk the struct instead. X509_cmp_current_time
 * IS a real exported function: returns <0 if the time is in the past, >0 if in
 * the future (0 on parse error).
 */
struct tls12_cinf_head {
    void *version; void *serialNumber; void *signature;
    void *issuer;  void *validity;
};
struct tls12_val { void *notBefore; void *notAfter; };

/* 1 = currently valid, 0 = expired/not-yet-valid/unknown */
static int tls12_cert_time_ok(void *h, void *x)
{
    X509_cmp_current_time_fn pCmp =
        (X509_cmp_current_time_fn)dlsym(h, "X509_cmp_current_time");
    if (!pCmp) return 0;                       /* can't check -> don't accept */
    struct tls12_x509_head *xh = (struct tls12_x509_head *)x;
    if (!xh || !xh->cert_info) return 0;
    struct tls12_cinf_head *ci = (struct tls12_cinf_head *)xh->cert_info;
    if (!ci || !ci->validity) return 0;
    struct tls12_val *v = (struct tls12_val *)ci->validity;
    if (!v || !v->notBefore || !v->notAfter) return 0;
    int nb = pCmp(v->notBefore);   /* want < 0: notBefore already passed */
    int na = pCmp(v->notAfter);    /* want > 0: notAfter still ahead */
    if (nb >= 0 || na <= 0) {
        sslErrorLog("tls12_cert_time_ok: cert outside validity window "
                    "(notBefore cmp=%d notAfter cmp=%d)\n", nb, na);
        return 0;
    }
    return 1;
}

/*
 * Returns:  1 = signature verified OK
 *           0 = not an ECDSA-SHA2 signature (caller should use normal path)
 *          -1 = it IS ECDSA-SHA2 but verification FAILED (hard error)
 */
static int tls12_verify_ecdsa_sha2(void *h, void *subject, void *issuer)
{
    i2d_X509_CINF_fn        pi2d_cinf    = (i2d_X509_CINF_fn)dlsym(h, "i2d_X509_CINF");
    X509_get_pubkey_ec_fn   pGetPub      = (X509_get_pubkey_ec_fn)dlsym(h, "X509_get_pubkey");
    EVP_PKEY_free_ec_fn     pPkeyFree    = (EVP_PKEY_free_ec_fn)dlsym(h, "EVP_PKEY_free");
    EVP_PKEY_get1_EC_KEY_fn pGetEC       = (EVP_PKEY_get1_EC_KEY_fn)dlsym(h, "EVP_PKEY_get1_EC_KEY");
    EC_KEY_free_fn          pECFree      = (EC_KEY_free_fn)dlsym(h, "EC_KEY_free");
    ECDSA_verify_fn         pECDSAver    = (ECDSA_verify_fn)dlsym(h, "ECDSA_verify");
    OBJ_obj2nid_fn          pObj2nid     = (OBJ_obj2nid_fn)dlsym(h, "OBJ_obj2nid");
    ASN1_STRING_data_fn     pStrData     = (ASN1_STRING_data_fn)dlsym(h, "ASN1_STRING_data");
    ASN1_STRING_length_fn   pStrLen      = (ASN1_STRING_length_fn)dlsym(h, "ASN1_STRING_length");
    X509_check_ca_fn        pCheckCA     = (X509_check_ca_fn)dlsym(h, "X509_check_ca");
    X509_check_issued_fn    pCheckIssued = (X509_check_issued_fn)dlsym(h, "X509_check_issued");

    if (!pi2d_cinf || !pGetPub || !pPkeyFree || !pGetEC || !pECFree ||
        !pECDSAver || !pObj2nid || !pStrData || !pStrLen || !pCheckCA || !pCheckIssued)
        return -1;  /* fail closed if verification primitives unavailable */

    struct tls12_x509_head *sx = (struct tls12_x509_head *)subject;
    if (!sx || !sx->cert_info || !sx->sig_alg || !sx->signature) return 0;

    struct tls12_algor *alg = (struct tls12_algor *)sx->sig_alg;
    if (!alg || !alg->algorithm) return 0;
    int signid = pObj2nid(alg->algorithm);

    unsigned char md[CC_SHA512_DIGEST_LENGTH];
    unsigned int  mdlen = 0;
    switch (signid) {
        case NID_ecdsa_with_SHA256: mdlen = CC_SHA256_DIGEST_LENGTH; break;
        case NID_ecdsa_with_SHA384: mdlen = CC_SHA384_DIGEST_LENGTH; break;
        case NID_ecdsa_with_SHA512: mdlen = CC_SHA512_DIGEST_LENGTH; break;
        default:
            return 0;   /* not ECDSA-SHA2: RSA/SHA1 paths work natively */
    }

    /* RFC 5280 issuer and CA constraints: an ordinary end-entity leaf key
     * MUST NOT be treated as a CA issuer even if it signed subject. */
    if (pCheckCA(issuer) <= 0 || pCheckIssued(issuer, subject) != 0) {
        return -1;
    }

    /* re-encode the TBSCertificate: exactly the bytes the signature covers */
    unsigned char *tbs = NULL;
    int tbslen = pi2d_cinf(sx->cert_info, &tbs);
    if (tbslen <= 0 || !tbs) {
        sslErrorLog("tls12_verify_ecdsa_sha2: i2d_X509_CINF failed\n");
        return -1;
    }

    switch (signid) {
        case NID_ecdsa_with_SHA256: CC_SHA256(tbs, (CC_LONG)tbslen, md); break;
        case NID_ecdsa_with_SHA384: CC_SHA384(tbs, (CC_LONG)tbslen, md); break;
        case NID_ecdsa_with_SHA512: CC_SHA512(tbs, (CC_LONG)tbslen, md); break;
    }
    {
        typedef void (*crypto_free_fn)(void*);
        crypto_free_fn cf = (crypto_free_fn)dlsym(h, "CRYPTO_free");
        if (cf) cf(tbs); else free(tbs);
    }

    const unsigned char *sig = pStrData(sx->signature);
    int siglen = pStrLen(sx->signature);
    if (!sig || siglen <= 0) return -1;

    int rc = -1;
    void *pkey = pGetPub(issuer);
    if (pkey) {
        void *eckey = pGetEC(pkey);
        if (eckey) {
            /* ECDSA_verify's first arg (type) is ignored for ECDSA in 0.9.8 */
            int vr = pECDSAver(0, md, (int)mdlen, sig, siglen, eckey);
            rc = (vr == 1) ? 1 : -1;
            sslErrorLog("tls12_verify_ecdsa_sha2: nid=%d mdlen=%u siglen=%d -> %s\n",
                        signid, mdlen, siglen, (vr == 1 ? "VALID" : "FAILED"));
            pECFree(eckey);
        } else {
            sslErrorLog("tls12_verify_ecdsa_sha2: issuer has no EC key\n");
        }
        pPkeyFree(pkey);
    } else {
        sslErrorLog("tls12_verify_ecdsa_sha2: cannot get issuer pubkey\n");
    }
    return rc;
}

/* index of x inside all[0..n) by pointer identity; -1 if not a peer cert.
 * Used to distinguish peer certs from anchor-store certs on chains built by
 * X509_verify_cert: store certs are distinct objects, so pointer comparison
 * is sufficient. */
static int tls12_peer_index(const void *x, void **all, int n)
{
    int i;
    for (i = 0; i < n; i++)
        if (all[i] == x) return i;
    return -1;
}

/* record a subject->issuer edge (for the leaf-to-top connectivity check)
 * when both endpoints are peer certs */
static void tls12_record_issuer_edge(void *subj, void *issr,
                                     void **all, int n, uint64_t *issuerBits)
{
    int s = tls12_peer_index(subj, all, n);
    int v = tls12_peer_index(issr, all, n);
    if (s >= 0 && v >= 0 && s != v)
        issuerBits[s] |= ((uint64_t)1 << v);
}

/*
 * Verify the peer cert chain via libcrypto. Returns noErr on success,
 * errSSLXCertChainInvalid on any failure (so the caller keeps -9807).
 *
 * certChain is the SSLCertificate linked list; per SSLProcessCertificate the
 * list is built root-FIRST (each received cert is prepended), so:
 *   - head of list  = last cert sent by server (nearest root / cross-cert)
 *   - tail of list  = leaf (end-entity)
 * We identify the leaf as the tail and feed the rest as untrusted intermediates.
 */
OSStatus sslVerifyCertChainOpenSSL(SSLContext *ctx,
                                   const SSLCertificate *certChain)
{
    void *h = tls12_libcrypto_handle();  /* process-wide once-init */
    if (!h) {
        sslErrorLog("sslVerifyCertChainOpenSSL: can't open libcrypto\n");
        return errSSLXCertChainInvalid;
    }

    d2i_X509_fn                 pd2i_X509     = (d2i_X509_fn)dlsym(h, "d2i_X509");
    X509_free_fn                pX509_free    = (X509_free_fn)dlsym(h, "X509_free");
    X509_STORE_new_fn           pStore_new    = (X509_STORE_new_fn)dlsym(h, "X509_STORE_new");
    X509_STORE_free_fn          pStore_free   = (X509_STORE_free_fn)dlsym(h, "X509_STORE_free");
    X509_STORE_add_cert_fn      pStore_add    = (X509_STORE_add_cert_fn)dlsym(h, "X509_STORE_add_cert");
    X509_STORE_CTX_new_fn       pCtx_new      = (X509_STORE_CTX_new_fn)dlsym(h, "X509_STORE_CTX_new");
    X509_STORE_CTX_free_fn      pCtx_free     = (X509_STORE_CTX_free_fn)dlsym(h, "X509_STORE_CTX_free");
    X509_STORE_CTX_init_fn      pCtx_init     = (X509_STORE_CTX_init_fn)dlsym(h, "X509_STORE_CTX_init");
    X509_verify_cert_fn         pVerify       = (X509_verify_cert_fn)dlsym(h, "X509_verify_cert");
    X509_STORE_CTX_get_error_fn pCtx_geterr   = (X509_STORE_CTX_get_error_fn)dlsym(h, "X509_STORE_CTX_get_error");
    X509_STORE_CTX_get_error_depth_fn pCtx_getdepth = (X509_STORE_CTX_get_error_depth_fn)dlsym(h, "X509_STORE_CTX_get_error_depth");
    sk_new_null_fn              psk_new       = (sk_new_null_fn)dlsym(h, "sk_new_null");
    sk_push_fn                  psk_push      = (sk_push_fn)dlsym(h, "sk_push");
    sk_free_fn                  psk_free      = (sk_free_fn)dlsym(h, "sk_free");
    BIO_new_file_fn             pBIO_new_file = (BIO_new_file_fn)dlsym(h, "BIO_new_file");
    BIO_free_fn                 pBIO_free     = (BIO_free_fn)dlsym(h, "BIO_free");
    PEM_read_bio_X509_fn        pPEM_read     = (PEM_read_bio_X509_fn)dlsym(h, "PEM_read_bio_X509");
    X509_get_ext_by_NID_fn      pExtByNID     = (X509_get_ext_by_NID_fn)dlsym(h, "X509_get_ext_by_NID");
    X509_get_ext_fn             pGetExt       = (X509_get_ext_fn)dlsym(h, "X509_get_ext");
    X509_EXTENSION_get_data_fn  pExtData      = (X509_EXTENSION_get_data_fn)dlsym(h, "X509_EXTENSION_get_data");
    ASN1_STRING_data_fn         pStrData      = (ASN1_STRING_data_fn)dlsym(h, "ASN1_STRING_data");
    ASN1_STRING_length_fn       pStrLen       = (ASN1_STRING_length_fn)dlsym(h, "ASN1_STRING_length");
    sk_num_fn                   pSkNum        = (sk_num_fn)dlsym(h, "sk_num");
    sk_value_fn                 pSkValue      = (sk_value_fn)dlsym(h, "sk_value");
    X509_STORE_CTX_get_chain_fn pGetChain     = (X509_STORE_CTX_get_chain_fn)dlsym(h, "X509_STORE_CTX_get_chain");

    if (!pd2i_X509 || !pX509_free || !pStore_new || !pStore_free || !pStore_add ||
        !pCtx_new || !pCtx_free || !pCtx_init || !pVerify || !pCtx_geterr ||
        !psk_new || !psk_push || !psk_free ||
        !pBIO_new_file || !pBIO_free ||
        !pPEM_read || !pExtByNID || !pGetExt || !pExtData || !pStrData || !pStrLen ||
        !pSkNum || !pSkValue || !pGetChain) {
        sslErrorLog("sslVerifyCertChainOpenSSL: missing libcrypto symbols\n");
        return errSSLXCertChainInvalid;
    }

    /* Algorithm/digest registration and OpenSSL threading setup happen once
     * per process via tls12_init_libcrypto_once() (pthread_once). No per-call
     * re-registration here -- that was racy under concurrent HTTPS. */

    OSStatus result = errSSLXCertChainInvalid;
    void *store = NULL, *sctx = NULL, *untrusted = NULL, *bio = NULL;
    void *leafX = NULL;
    /* parsed X509s we own and must free: intermediates + leaf */
    void *owned[64];
    int  nowned = 0;

    /* ---- 1. parse the chain. SSLProcessCertificate prepends each received
     * cert onto ctx->peerCert, so the list is ROOT-FIRST and the TAIL is the
     * actual handshake leaf (the first cert sent on the wire, whose key
     * sslCert.c / sslKeyExchange.c use for SKE/RSA verification). ---- */
    void *intermediates[63];
    int   nInter = 0;
    {
        const SSLCertificate *c;
        int idx = 0;
        for (c = certChain; c != NULL; c = c->next, idx++) {
            const unsigned char *p = (const unsigned char *)c->derCert.data;
            void *x;
            if (nowned >= 64) {
                sslErrorLog("sslVerifyCertChainOpenSSL: cert chain exceeds 64 certs\n");
                goto done;
            }
            x = pd2i_X509(NULL, &p, (long)c->derCert.length);
            if (!x) {
                sslErrorLog("sslVerifyCertChainOpenSSL: d2i_X509 failed at idx %d\n", idx);
                goto done;
            }
            owned[nowned++] = x;
        }
        if (nowned == 0) goto done;
        leafX = owned[nowned - 1];   /* tail = handshake leaf */
        {
            int i;
            for (i = 0; i < nowned - 1; i++) {
                intermediates[nInter++] = owned[i];
            }
        }
        sslErrorLog("sslVerifyCertChainOpenSSL: parsed %d cert(s) (tail idx %d is handshake leaf)\n",
                    nowned, nowned - 1);
    }

    /* ---- 2. build the trust store from the anchor PEM bundle ONLY ---- */
    store = pStore_new();
    if (!store) goto done;

    bio = pBIO_new_file(ANCHOR_BUNDLE, "r");
    if (!bio) {
        sslErrorLog("sslVerifyCertChainOpenSSL: cannot open anchor bundle "
                    ANCHOR_BUNDLE "\n");
        goto done;
    }
    {
        int added = 0;
        void *ax;
        while ((ax = pPEM_read(bio, NULL, NULL, NULL)) != NULL) {
            if (pStore_add(store, ax)) added++;
            pX509_free(ax);   /* X509_STORE_add_cert up-refs; free our ref */
        }
        if (added == 0) {
            sslErrorLog("sslVerifyCertChainOpenSSL: no anchors loaded\n");
            goto done;
        }
        sslErrorLog("sslVerifyCertChainOpenSSL: loaded %d anchors\n", added);
    }

    /* Pass peer intermediates on the untrusted stack (NOT into the trust store,
     * where membership alone grants trust). */
    untrusted = psk_new();
    if (!untrusted) goto done;
    {
        int i;
        for (i = 0; i < nInter; i++) {
            psk_push(untrusted, intermediates[i]);
        }
        sslErrorLog("sslVerifyCertChainOpenSSL: queued %d untrusted intermediates\n", nInter);
    }

    /* ---- 3. verify the chain ---- */
    sctx = pCtx_new();
    if (!sctx) goto done;
    if (!pCtx_init(sctx, store, leafX, untrusted)) goto done;

    {
        int vr = pVerify(sctx);
        if (vr == 1) {
            /* chain cryptographically valid & chains to a trusted anchor */
            result = noErr;
        } else {
            int err = pCtx_geterr(sctx);
            int depth = pCtx_getdepth ? pCtx_getdepth(sctx) : -1;
            sslErrorLog("sslVerifyCertChainOpenSSL: X509_verify_cert rc=%d err=%d depth=%d\n",
                        vr, err, depth);

            /* X509_V_ERR_CERT_SIGNATURE_FAILURE == 7. On 0.9.8 this is what we
             * get for EVERY ecdsa-with-SHA256/384/512 link, because
             * ASN1_item_verify has no digest for those OIDs ("unknown message
             * digest algorithm") -- not because the signature is bad. Redo the
             * chain by hand: verify each link's ECDSA-SHA2 signature with
             * ECDSA_verify over a CommonCrypto digest of the re-encoded TBS,
             * and require the chain to still terminate in a cert from the
             * anchor bundle. Any non-ECDSA-SHA2 link, or any failed signature,
             * aborts -- we never accept a chain libcrypto rejected for a real
             * reason. */
            if (err == 7) {
                int i, ok = 1, ecLinks = 0;
                int unverIdx[64], unver = 0;
                /* Chain ORDER is not reliable here: the file header documents the
                 * SSLCertificate list as root-FIRST (SSLProcessCertificate
                 * prepends each received cert) while the parse loop above labels
                 * index 0 as the leaf. Measured on cnn.com: index 0 carried the
                 * INTERMEDIATE's 104-byte signature, not the leaf's 102-byte one,
                 * so index 0 is NOT the leaf. Rather than depend on either
                 * claim, find each cert's issuer by trying every other cert:
                 * a link is good if some other cert's public key verifies it.
                 * This is order-independent and cannot silently pair the wrong
                 * two certs. */
                void *all[64];
                int   nall = 0;
                /* issuerBits[i] bit j set == cert j's key verified cert i's
                 * ECDSA-SHA2 signature (j is i's issuer). Feeds both the
                 * verified[] flags and the leaf-to-top connectivity check. */
                uint64_t issuerBits[64];
                all[nall++] = leafX;
                for (i = 0; i < nInter && nall < 64; i++)
                    all[nall++] = intermediates[i];

                /* every cert except the chain top must be verifiable by some
                 * other cert in the set; the top is checked against anchors.
                 * Record EVERY verifying issuer -- no early break: the
                 * connectivity pass below needs the full edge set (a cert can
                 * legitimately be verifiable by more than one cross-cert). */
                {
                    int verified[64];
                    int j;
                    for (i = 0; i < nall; i++) { verified[i] = 0; issuerBits[i] = 0; }
                    for (i = 0; i < nall; i++) {
                        for (j = 0; j < nall; j++) {
                            if (i == j) continue;
                            if (tls12_verify_ecdsa_sha2(h, all[i], all[j]) == 1) {
                                verified[i] = 1;
                                issuerBits[i] |= ((uint64_t)1 << j);
                                ecLinks++;
                                sslErrorLog("sslVerifyCertChainOpenSSL: cert %d verified "
                                            "by cert %d (ECDSA-SHA2)\n", i, j);
                            }
                        }
                    }
                    /* Any cert the ECDSA pairing cannot verify (it only covers
                     * EC-signed links) must chain to a bundle anchor through
                     * the remaining, RSA-signed links. 2026-09: cross-signed
                     * chains (e.g. static.files.bbci.co.uk: leaf(EC) ->
                     * GlobalSign ECC OV CA 2018(EC) -> R5-cross-by-R3 ->
                     * R3-cross-by-R1) leave TWO certs unverified because the
                     * cross-cert links are RSA; requiring exactly one top
                     * failed these chains closed. unver == 0 is still
                     * rejected: a set signed only by its own members has no
                     * top and can never reach an anchor. */
                    {
                        for (i = 0; i < nall; i++)
                            if (!verified[i]) unverIdx[unver++] = i;
                        if (unver < 1) {
                            sslErrorLog("sslVerifyCertChainOpenSSL: no unverified "
                                        "chain top (cycle?)\n");
                            ok = 0;
                        }
                    }
                }

                /* Check which unverified certs chain to a trusted anchor using
                 * the pure anchor-only store (already populated above) plus
                 * the other peer certs on the untrusted stack. */
                if (ok && ecLinks > 0) {
                    int anyAnchored = 0;
                    int topAnchored[64];
                    int ui;
                    for (ui = 0; ui < unver; ui++) topAnchored[ui] = 0;
                    for (ui = 0; ui < unver; ui++) {
                        void *uCert = all[unverIdx[ui]];
                        void *uctx = pCtx_new();
                        void *usk = psk_new();
                        int uOk = 0;
                        int k;
                        if (usk) {
                            for (k = 0; k < nall; k++)
                                if (k != unverIdx[ui]) psk_push(usk, all[k]);
                        }
                        if (uctx && pCtx_init(uctx, store, uCert, usk)) {
                            int tvr = pVerify(uctx);
                            int terr = pCtx_geterr(uctx);
                            if (tvr == 1) {
                                uOk = 1;
                                /* the built chain's links were all verified
                                 * natively -- record them as issuer edges for
                                 * the connectivity check below */
                                {
                                    void *chn = pGetChain(uctx);
                                    int cn = chn ? pSkNum(chn) : 0;
                                    int ci;
                                    for (ci = 0; ci + 1 < cn; ci++)
                                        tls12_record_issuer_edge(pSkValue(chn, ci),
                                                                 pSkValue(chn, ci + 1),
                                                                 all, nall, issuerBits);
                                }
                            } else if (terr == 7) {
                                /* err 7 may be raised by an ECDSA-SHA2 link
                                 * ANYWHERE in the built chain, not only by
                                 * uCert's own link to an anchor. Retry the
                                 * FAILING SUBJECT (chain[depth]):
                                 *  - precisely, against chain[depth+1] when
                                 *    that issuer is a bundle anchor (non-peer);
                                 *  - at the chain top, when the failing "link"
                                 *    is a store anchor's own ECDSA self-sig
                                 *    (trust comes from membership, not the
                                 *    self-signature);
                                 *  - as a fallback, against every bundle
                                 *    anchor (alternative cross-cert paths,
                                 *    including a server-sent duplicate of the
                                 *    anchor itself).
                                 * Links below the failing one were verified
                                 * natively during chain building. */
                                int depth = pCtx_getdepth ? pCtx_getdepth(uctx) : -1;
                                void *chn = pGetChain(uctx);
                                int cn = chn ? pSkNum(chn) : 0;
                                int ci;
                                for (ci = 0; ci + 1 < cn && ci < depth; ci++)
                                    tls12_record_issuer_edge(pSkValue(chn, ci),
                                                             pSkValue(chn, ci + 1),
                                                             all, nall, issuerBits);
                                if (depth >= 0 && depth < cn) {
                                    void *subj = pSkValue(chn, depth);
                                    if (depth + 1 < cn) {
                                        void *issr = pSkValue(chn, depth + 1);
                                        if (tls12_peer_index(issr, all, nall) < 0 &&
                                            tls12_cert_time_ok(h, issr) &&
                                            tls12_verify_ecdsa_sha2(h, subj, issr) == 1)
                                            uOk = 1;
                                    } else if (tls12_peer_index(subj, all, nall) < 0 &&
                                               tls12_cert_time_ok(h, subj)) {
                                        /* terminal link is the store anchor's
                                         * own ECDSA self-signature */
                                        uOk = 1;
                                    }
                                    if (!uOk) {
                                        void *abio = pBIO_new_file(ANCHOR_BUNDLE, "r");
                                        if (abio) {
                                            void *ax;
                                            while ((ax = pPEM_read(abio, NULL, NULL, NULL)) != NULL) {
                                                int r = (tls12_cert_time_ok(h, ax) &&
                                                         tls12_verify_ecdsa_sha2(h, subj, ax) == 1);
                                                pX509_free(ax);
                                                if (r) { uOk = 1; break; }
                                            }
                                            pBIO_free(abio);
                                        }
                                    }
                                }
                            }
                        }
                        if (uctx) pCtx_free(uctx);
                        if (usk) psk_free(usk);
                        if (uOk) {
                            sslErrorLog("sslVerifyCertChainOpenSSL: cert %d anchored\n",
                                        unverIdx[ui]);
                            topAnchored[ui] = 1;
                            anyAnchored = 1;
                        } else {
                            sslErrorLog("sslVerifyCertChainOpenSSL: cert %d does not "
                                        "reach a trusted anchor\n", unverIdx[ui]);
                        }
                    }
                    if (anyAnchored) {
                        /* Connectivity (RFC 5280 leaf-to-anchor path): MUST
                         * start strictly at the handshake leaf (all[0] == leafX,
                         * tail of ctx->peerCert), NEVER an arbitrary SAN-matching
                         * cert in the peer bag. Starting from all[0] binds the
                         * TLS handshake key to the anchored chain; requiring
                         * time validity on every traversed node guarantees the
                         * full leaf-to-anchor path is valid. */
                        int root = 0, ci, head = 0, tail = 0;
                        int queue[64], seen[64];
                        int leafReachedAnchor = 0;
                        for (ci = 0; ci < nall; ci++) seen[ci] = 0;
                        if (tls12_cert_time_ok(h, all[root])) {
                            queue[tail++] = root;
                            seen[root] = 1;
                        }
                        while (head < tail) {
                            uint64_t bits = issuerBits[queue[head++]];
                            int nb;
                            for (nb = 0; nb < nall; nb++)
                                if (((bits >> nb) & 1) && !seen[nb] &&
                                    tls12_cert_time_ok(h, all[nb])) {
                                    seen[nb] = 1;
                                    queue[tail++] = nb;
                                }
                        }
                        for (ui = 0; ui < unver; ui++) {
                            if (topAnchored[ui] && seen[unverIdx[ui]]) {
                                leafReachedAnchor = 1;
                                break;
                            }
                        }
                        if (leafReachedAnchor) {
                            result = noErr;
                            sslErrorLog("sslVerifyCertChainOpenSSL: chain VALID via "
                                        "manual ECDSA-SHA2 verification (%d EC "
                                        "link(s), handshake leaf 0 reaches anchored top %d)\n",
                                        ecLinks, unverIdx[ui]);
                        } else {
                            sslErrorLog("sslVerifyCertChainOpenSSL: handshake leaf "
                                        "(cert 0) does not reach any anchored top -- "
                                        "rejecting\n");
                            result = errSSLXCertChainInvalid;
                        }
                    } else {
                        sslErrorLog("sslVerifyCertChainOpenSSL: ECDSA-SHA2 links OK but "
                                    "chain does not reach a trusted anchor\n");
                        result = errSSLXCertChainInvalid;
                    }
                } else {
                    result = errSSLXCertChainInvalid;
                }
            } else {
                result = errSSLXCertChainInvalid;
            }
        }
    }

    /* ---- 4. hostname/IP check (SAN dNSName / iPAddress) on handshake leaf ---- */
    if (result == noErr && ctx->peerDomainName && ctx->peerDomainNameLen > 0) {
        int idx = pExtByNID(leafX, NID_subject_alt_name, -1);
        int hostOK = 0;
        if (idx >= 0) {
            void *ext = pGetExt(leafX, idx);
            if (ext) {
                void *os = pExtData(ext);      /* ASN1_OCTET_STRING */
                if (os) {
                    const unsigned char *der = pStrData(os);
                    int derlen = pStrLen(os);
                    if (der && derlen > 0) {
                        hostOK = tls12_san_der_matches_host(der, derlen,
                                     ctx->peerDomainName, ctx->peerDomainNameLen);
                    }
                }
            }
        }
        if (!hostOK) {
            sslErrorLog("sslVerifyCertChainOpenSSL: handshake leaf SAN did not match host\n");
            result = errSSLHostNameMismatch;
        } else {
            sslErrorLog("sslVerifyCertChainOpenSSL: handshake leaf SAN matched\n");
        }
    }

done:
    if (sctx)      pCtx_free(sctx);
    if (bio)       pBIO_free(bio);
    if (untrusted) psk_free(untrusted);
    if (store)     pStore_free(store);
    {
        int i;
        for (i = 0; i < nowned; i++) if (owned[i]) pX509_free(owned[i]);
    }
    if (result == noErr) {
        sslErrorLog("sslVerifyCertChainOpenSSL: chain VALID via libcrypto "
                    "(CSSM TP could not parse EC leaf)\n");
    }
    return result;
}


/* ------------------------------------------------------------------------
 * tls12ExtractRSAPubKey - extract RSA modulus+exponent from a leaf cert DER
 * via libcrypto, for the i386 path where CSSM_CL_CertGetKeyInfo fails on
 * modern RSA certs. Layout-independent: serialize the RSA pubkey with
 * i2d_RSAPublicKey (DER = SEQUENCE{INTEGER modulus, INTEGER exponent}) and
 * parse the two INTEGERs, so we never depend on the 0.9.8 RSA struct layout.
 * Returns malloc'd modulus/exponent (caller frees). Returns 0 on success.
 * ---------------------------------------------------------------------- */
#include <stdlib.h>
typedef void *(*d2i_X509_rsa_fn)(void **px, const unsigned char **in, long len);
typedef void  (*X509_free_rsa_fn)(void *x);
typedef void *(*X509_get_pubkey_rsa_fn)(void *x);
typedef void  (*EVP_PKEY_free_rsa_fn)(void *pkey);
typedef void *(*EVP_PKEY_get1_RSA_fn)(void *pkey);
typedef void  (*RSA_free_fn)(void *rsa);
typedef int   (*i2d_RSAPublicKey_fn)(void *rsa, unsigned char **pp);

/* minimal DER INTEGER reader: at *p (tag 0x02), read length, return value ptr
 * and length, advance *p past the element. Returns 0 on success. Skips a
 * leading 0x00 sign byte. */
static int tls12_der_int(const unsigned char **p, const unsigned char *end,
                         const unsigned char **val, unsigned int *vlen)
{
    const unsigned char *q = *p;
    if (q >= end || *q != 0x02) return -1;   /* INTEGER tag */
    q++;
    if (q >= end) return -1;
    unsigned int len;
    if ((*q & 0x80) == 0) { len = *q; q++; }
    else {
        int nb = *q & 0x7f; q++;
        if (nb < 1 || nb > 3 || q + nb > end) return -1;
        len = 0; while (nb--) { len = (len << 8) | *q++; }
    }
    if (q + len > end) return -1;
    /* strip leading zero sign byte */
    if (len > 1 && q[0] == 0x00) { q++; len--; }
    *val = q; *vlen = len;
    *p = q + len;   /* advance past value */
    return 0;
}

int tls12ExtractRSAPubKey(const unsigned char *derCert, long derLen,
                          unsigned char **modOut, unsigned int *modLen,
                          unsigned char **expOut, unsigned int *expLen)
{
    static void *h = NULL;
    if (!h) h = dlopen(LIBCRYPTO_PATH, RTLD_LAZY);
    if (!h) return -1;
    d2i_X509_rsa_fn        pd2i = (d2i_X509_rsa_fn)dlsym(h,"d2i_X509");
    X509_free_rsa_fn       pxf  = (X509_free_rsa_fn)dlsym(h,"X509_free");
    X509_get_pubkey_rsa_fn pgp  = (X509_get_pubkey_rsa_fn)dlsym(h,"X509_get_pubkey");
    EVP_PKEY_free_rsa_fn   ppf  = (EVP_PKEY_free_rsa_fn)dlsym(h,"EVP_PKEY_free");
    EVP_PKEY_get1_RSA_fn   pgr  = (EVP_PKEY_get1_RSA_fn)dlsym(h,"EVP_PKEY_get1_RSA");
    RSA_free_fn            prf  = (RSA_free_fn)dlsym(h,"RSA_free");
    i2d_RSAPublicKey_fn    pi2d = (i2d_RSAPublicKey_fn)dlsym(h,"i2d_RSAPublicKey");
    if(!pd2i||!pxf||!pgp||!ppf||!pgr||!prf||!pi2d) return -1;

    const unsigned char *pp = derCert;
    void *x = pd2i(NULL,&pp,derLen);
    if(!x) return -1;
    int rc = -1;
    void *pkey = pgp(x);
    if(pkey){
        void *rsa = pgr(pkey);
        if(rsa){
            /* serialize: DER = SEQUENCE { INTEGER n, INTEGER e } */
            unsigned char *der = NULL;
            int dlen = pi2d(rsa, &der);
            if(dlen > 0 && der){
                const unsigned char *q = der, *end = der + dlen;
                /* outer SEQUENCE */
                if(q < end && *q == 0x30){
                    q++;
                    /* skip seq length */
                    if(q < end){
                        if((*q & 0x80)==0){ q++; }
                        else { int nb=*q&0x7f; q++; q += nb; }
                    }
                    const unsigned char *nval,*eval; unsigned int nl,el;
                    if(tls12_der_int(&q,end,&nval,&nl)==0 &&
                       tls12_der_int(&q,end,&eval,&el)==0 &&
                       nl>0 && el>0 && nl<2048 && el<16){
                        unsigned char *mb=(unsigned char*)malloc(nl);
                        unsigned char *ebuf=(unsigned char*)malloc(el);
                        if(mb&&ebuf){
                            memcpy(mb,nval,nl); memcpy(ebuf,eval,el);
                            *modOut=mb; *modLen=nl; *expOut=ebuf; *expLen=el;
                            rc=0;
                        } else { if(mb)free(mb); if(ebuf)free(ebuf); }
                    }
                }
                /* i2d allocated der via OPENSSL_malloc; free via libc free is
                 * not strictly correct but libcrypto 0.9.8 OPENSSL_malloc ==
                 * malloc. To be safe, use CRYPTO_free if available. */
                {
                    typedef void (*crypto_free_fn)(void*);
                    crypto_free_fn cf = (crypto_free_fn)dlsym(h,"CRYPTO_free");
                    if(cf) cf(der); else free(der);
                }
            }
            prf(rsa);
        }
        ppf(pkey);
    }
    pxf(x);
    return rc;
}
