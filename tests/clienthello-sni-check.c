/*
 * tests/clienthello-sni-check.c — on-target check that SSLEncodeClientHello
 * writes the RFC 6066 server_name (SNI) extension from tls12HostnameLen().
 *
 * tests/san-match-check.c covers the helper; this covers the encoder that
 * consumes it. For each peer name a fresh client SSLContext is created,
 * SSLHandshake() is run against I/O callbacks that never touch the network,
 * and the FIRST record handed to the write callback -- the ClientHello -- is
 * captured and parsed:
 *
 *   record header -> handshake header -> legacy_version, random, session_id,
 *   cipher_suites, compression_methods -> extensions -> server_name
 *
 * The server_name extension's three length fields must be self-consistent
 * (extension_data == 5 + HostName, server_name_list == 3 + HostName), the
 * extension block must end exactly where its own length says, and HostName
 * must equal the peer name minus a SOLE trailing dot. A peer name that is
 * not usable (set with length 0, or left unset) must yield no server_name
 * extension at all; a malformed one ("name..") must be emitted untouched,
 * never rewritten.
 *
 * Build & run on 10.6.8 against the framework under test:
 *   gcc -arch x86_64 -mmacosx-version-min=10.6 -std=gnu99 -O2 \
 *       -framework Security -framework CoreFoundation \
 *       -o clienthello-sni-check tests/clienthello-sni-check.c
 *   DYLD_FRAMEWORK_PATH=/path/to/testfw ./clienthello-sni-check
 * (omit DYLD_FRAMEWORK_PATH to exercise the installed framework)
 */

#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <Security/SecureTransport.h>

#define CAP_MAX 16384

static unsigned char cap[CAP_MAX];
static size_t capLen = 0;
static int fails = 0;

/* No network: keep the first record (the ClientHello), then abort. */
static OSStatus io_write(SSLConnectionRef ref, const void *data, size_t *len)
{
    (void)ref;
    if (capLen == 0 && *len <= CAP_MAX) {
        memcpy(cap, data, *len);
        capLen = *len;
    }
    return errSSLClosedAbort;
}

static OSStatus io_read(SSLConnectionRef ref, void *data, size_t *len)
{
    (void)ref; (void)data;
    *len = 0;
    return errSSLClosedAbort;
}

/* Run the handshake far enough to emit the ClientHello into `cap`.
 * Returns 0 on success (a record was captured), -1 otherwise. */
static int capture_client_hello(const char *name, size_t nameLen)
{
    SSLContextRef ctx = NULL;
    OSStatus err;

    capLen = 0;
    err = SSLNewContext(false, &ctx);
    if (err != noErr || ctx == NULL) {
        printf("FAIL SSLNewContext -> %d\n", (int)err);
        return -1;
    }
    SSLSetIOFuncs(ctx, io_read, io_write);
    SSLSetConnection(ctx, (SSLConnectionRef)(intptr_t)1);
    /* name == NULL leaves the peer name unset; "" sets it with length 0 */
    if (name != NULL)
        SSLSetPeerDomainName(ctx, name, nameLen);

    do {
        err = SSLHandshake(ctx);
    } while (err == errSSLWouldBlock);
    /* anything but a clean finish is expected: the write callback aborts */
    if (err == noErr) {
        printf("FAIL SSLHandshake completed without network (unexpected)\n");
        fails++;
    }
    SSLDisposeContext(ctx);

    if (capLen == 0) {
        printf("FAIL no ClientHello record reached the write callback\n");
        return -1;
    }
    return 0;
}

static unsigned int rd16(const unsigned char *p) { return (p[0] << 8) | p[1]; }

/* Parse the captured record. On success returns 0 and fills *host and *hostLen
 * (NULL/0 when the ClientHello carries no server_name extension).
 * Returns -1 on any structural inconsistency (fails closed). */
static int parse_client_hello_sni(const unsigned char **host, size_t *hostLen,
                                  size_t *extBlockLen)
{
    const unsigned char *p = cap, *msg, *q, *msgEnd, *extEnd;
    size_t recLen, bodyLen, hsLen, msgLen;

    *host = NULL; *hostLen = 0; *extBlockLen = 0;
    if (capLen < 5) { printf("FAIL capture shorter than a record header\n"); return -1; }
    if (p[0] != 22) { printf("FAIL first record is not handshake (type %u)\n", p[0]); return -1; }
    recLen = rd16(p + 3);
    bodyLen = capLen - 5;
    if (bodyLen > recLen) bodyLen = recLen;
    if (bodyLen < 4) { printf("FAIL record body too short\n"); return -1; }

    if (p[5] != 1) { printf("FAIL first handshake message is not ClientHello (type %u)\n", p[5]); return -1; }
    hsLen = ((size_t)p[6] << 16) | ((size_t)p[7] << 8) | p[8];
    msg = p + 9;
    msgLen = bodyLen - 4;
    if (msgLen > hsLen) msgLen = hsLen;
    msgEnd = msg + msgLen;
    if (msgLen < 35) { printf("FAIL ClientHello truncated (%lu bytes)\n", (unsigned long)msgLen); return -1; }

    q = msg + 2 + 32;                      /* legacy_version + random */
    if (q >= msgEnd) { printf("FAIL truncated before session_id\n"); return -1; }
    q += 1 + q[0];                         /* session_id */
    if (q + 2 > msgEnd) { printf("FAIL truncated before cipher_suites\n"); return -1; }
    q += 2 + rd16(q);                      /* cipher_suites */
    if (q + 1 > msgEnd) { printf("FAIL truncated before compression_methods\n"); return -1; }
    q += 1 + q[0];                         /* compression_methods */
    if (q + 2 > msgEnd) {
        return 0;                          /* no extensions block: no SNI */
    }
    *extBlockLen = rd16(q);
    q += 2;
    extEnd = q + *extBlockLen;
    if (extEnd > msgEnd) { printf("FAIL extensions length overruns ClientHello\n"); return -1; }

    while (q + 4 <= extEnd) {
        unsigned int type = rd16(q), elen = rd16(q + 2);
        const unsigned char *d = q + 4;
        if (d + elen > extEnd) { printf("FAIL extension %u overruns extensions block\n", type); return -1; }
        if (type == 0) {                   /* server_name */
            if (*host) { printf("FAIL duplicate server_name extension\n"); return -1; }
            if (elen < 5) { printf("FAIL server_name too short (%u)\n", elen); return -1; }
            if (rd16(d) != elen - 2) { printf("FAIL server_name_list length %u != extension_data - 2\n", rd16(d)); return -1; }
            if (d[2] != 0) { printf("FAIL server_name name_type %u is not host_name\n", d[2]); return -1; }
            if (5 + rd16(d + 3) != elen) { printf("FAIL HostName length %u inconsistent with extension_data %u\n", rd16(d + 3), elen); return -1; }
            *host = d + 5;
            *hostLen = rd16(d + 3);
        }
        q = d + elen;
    }
    if (q != extEnd) { printf("FAIL extensions block length does not match its content\n"); return -1; }
    return 0;
}

static void check(const char *label, const char *name, size_t nameLen,
                  const char *expHost, size_t expLen)
{
    const unsigned char *host = NULL;
    size_t hostLen = 0, extBlockLen = 0;

    if (capture_client_hello(name, nameLen) != 0) { fails++; return; }
    if (parse_client_hello_sni(&host, &hostLen, &extBlockLen) != 0) { fails++; return; }

    if (expHost == NULL) {
        if (host != NULL) {
            printf("FAIL %-44s (server_name present with %lu bytes, expected none)\n",
                   label, (unsigned long)hostLen);
            fails++;
        } else {
            printf("ok   %-44s (no server_name extension)\n", label);
        }
        return;
    }
    if (host == NULL) {
        printf("FAIL %-44s (no server_name extension, expected %lu bytes)\n",
               label, (unsigned long)expLen);
        fails++;
        return;
    }
    if (hostLen != expLen || memcmp(host, expHost, expLen) != 0) {
        printf("FAIL %-44s (HostName=%.*s (%lu bytes), expected %.*s (%lu bytes))\n",
               label, (int)hostLen, (const char *)host, (unsigned long)hostLen,
               (int)expLen, expHost, (unsigned long)expLen);
        fails++;
        return;
    }
    printf("ok   %-44s (HostName=%.*s, extensions block %lu bytes)\n",
           label, (int)hostLen, (const char *)host, (unsigned long)extBlockLen);
}

int main(void)
{
    struct { const char *label; const char *name; size_t nameLen;
             const char *expHost; size_t expLen; } cases[] = {
        { "sole trailing dot stripped (iTunes 11)", "s.mzstatic.com.",  15, "s.mzstatic.com",   14 },
        { "plain host unchanged",                  "s.mzstatic.com",   14, "s.mzstatic.com",   14 },
        { "double trailing dot left untouched",    "s.mzstatic.com..", 16, "s.mzstatic.com..", 16 },
        { "single-label FQDN stripped",            "localhost.",        10, "localhost",         9 },
        { "lone dot not a trailing-dot name",      ".",                  1, ".",                 1 },
        { "empty peer name (len 0) -> no SNI",     "",                  0, NULL,               0 },
        { "no peer name -> no SNI",                NULL,                 0, NULL,               0 },
    };
    size_t i, n = sizeof(cases) / sizeof(cases[0]);

    for (i = 0; i < n; i++)
        check(cases[i].label, cases[i].name, cases[i].nameLen,
              cases[i].expHost, cases[i].expLen);

    printf(fails ? "FAILED (%d)\n" : "PASS\n", fails);
    return fails != 0;
}
