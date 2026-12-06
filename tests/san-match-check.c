/*
 * tests/san-match-check.c — Unit tests for tls12_san_der_matches_host()
 * in src/tls12_chainverify.c (shared across tls12_chainverify + tls12_trusteval),
 * and for tls12HostnameLen() which feeds both that matcher and the ClientHello
 * SNI writer.
 *
 * Verifies:
 *   - Direct-child iPAddress (tag 0x87) matching for IPv4 and IPv6 literals
 *   - Direct-child dNSName (tag 0x82) matching (case-insensitive, single wildcard)
 *   - Anti-spoofing: nested 0x87 or 0x82 inside otherName (0xa0) MUST NOT match
 *   - Direct dNSName following an otherName (0xa0) entry still matches cleanly
 *   - Type isolation: IP literals never match dNSName; DNS names never match iPAddress
 *   - Trailing root-label dot: "host." equals "host" (iTunes 11 passes
 *     "s.mzstatic.com."); only a SOLE trailing dot is stripped -- "host.."
 *     is malformed and left untouched, wrong names still fail
 *   - Malformed / truncated / non-SEQUENCE DER fails closed
 *
 * Build & run on 10.6.8 (linking the compiled tls12_chainverify.o from a build):
 *   cc -O2 -o /tmp/san-match-check tests/san-match-check.c /path/to/tls12_chainverify.o
 *   /tmp/san-match-check
 */

#include <stdio.h>
#include <string.h>

extern int tls12_san_der_matches_host(const unsigned char *der, int derlen,
                                      const char *host, size_t hlen);
extern size_t tls12HostnameLen(const char *name, size_t len);

static int fails = 0;

static void check_len(const char *name, const char *in, size_t expected)
{
    size_t got = tls12HostnameLen(in, strlen(in));
    if (got != expected) {
        printf("FAIL %-45s (in=%s got=%lu expected=%lu)\n", name, in,
               (unsigned long)got, (unsigned long)expected);
        fails++;
    } else {
        printf("ok   %s\n", name);
    }
}

static void check(const char *name, const unsigned char *der, int derlen,
                  const char *host, int expected)
{
    int got = tls12_san_der_matches_host(der, derlen, host, strlen(host));
    if (got != expected) {
        printf("FAIL %-45s (host=%s got=%d expected=%d)\n",
               name, host, got, expected);
        fails++;
    } else {
        printf("ok   %s\n", name);
    }
}

int main(void)
{
    /* 1. Direct IPv4 iPAddress 1.1.1.1: SEQUENCE { [7] 01 01 01 01 } */
    const unsigned char direct_v4[] = { 0x30, 0x06, 0x87, 0x04, 1, 1, 1, 1 };
    check("direct IPv4 match",        direct_v4, sizeof(direct_v4), "1.1.1.1", 1);
    check("direct IPv4 mismatch",     direct_v4, sizeof(direct_v4), "1.1.1.2", 0);
    check("DNS host vs IPv4 SAN",     direct_v4, sizeof(direct_v4), "one.one.one.one", 0);

    /* 2. Direct IPv6 iPAddress 2606:4700:4700::1111 */
    const unsigned char direct_v6[] = {
        0x30, 0x12, 0x87, 0x10,
        0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x11, 0x11
    };
    check("direct IPv6 compressed",   direct_v6, sizeof(direct_v6), "2606:4700:4700::1111", 1);
    check("direct IPv6 expanded",     direct_v6, sizeof(direct_v6), "2606:4700:4700:0:0:0:0:1111", 1);
    check("direct IPv6 mismatch",     direct_v6, sizeof(direct_v6), "2606:4700:4700::1001", 0);

    /* 3. Anti-spoofing: nested 0x87 inside otherName [0] (0xa0) MUST NOT match */
    const unsigned char nested_ip[] = {
        0x30, 0x08, 0xa0, 0x06, 0x87, 0x04, 1, 1, 1, 1
    };
    check("nested 0x87 in otherName rejected", nested_ip, sizeof(nested_ip), "1.1.1.1", 0);

    /* 4. Anti-spoofing: nested 0x82 ("victim.com") inside otherName [0] (0xa0) */
    const unsigned char nested_dns[] = {
        0x30, 0x0e, 0xa0, 0x0c, 0x82, 0x0a,
        'v','i','c','t','i','m','.','c','o','m'
    };
    check("nested 0x82 in otherName rejected", nested_dns, sizeof(nested_dns), "victim.com", 0);

    /* 5. Direct dNSName following an otherName [0] entry (skip 0xa0, match 0x82) */
    const unsigned char after_other[] = {
        0x30, 0x12,
        0xa0, 0x06, 0x87, 0x04, 1, 1, 1, 1,
        0x82, 0x08, 't','e','s','t','.','c','o','m'
    };
    check("otherName skipped, nested IP rejected", after_other, sizeof(after_other), "1.1.1.1", 0);
    check("otherName skipped, direct DNS matched", after_other, sizeof(after_other), "TEST.COM", 1);

    /* 6. Wildcard & type isolation on dNSName */
    const unsigned char wild_dns[] = {
        0x30, 0x0f, 0x82, 0x0d,
        '*','.','e','x','a','m','p','l','e','.','c','o','m'
    };
    check("wildcard single-label match",   wild_dns, sizeof(wild_dns), "www.example.com", 1);
    check("wildcard multi-label rejected", wild_dns, sizeof(wild_dns), "a.b.example.com", 0);
    check("wildcard apex rejected",        wild_dns, sizeof(wild_dns), "example.com", 0);

    const unsigned char ip_in_dns[] = {
        0x30, 0x09, 0x82, 0x07, '1','.','1','.','1','.','1'
    };
    check("IP literal vs dNSName rejected", ip_in_dns, sizeof(ip_in_dns), "1.1.1.1", 0);

    /* 7. Trailing root-label dot: iTunes 11's "s.mzstatic.com." reference
     *    identity. A sole trailing dot is stripped before matching; a
     *    double dot (empty label) is malformed and never matches. */
    const unsigned char mz_dns[] = {
        0x30, 0x10, 0x82, 0x0e,      /* SEQUENCE(16) { [2] "s.mzstatic.com" (14) } */
        's','.','m','z','s','t','a','t','i','c','.','c','o','m'
    };
    check("trailing dot FQDN matches dNSName",   mz_dns, sizeof(mz_dns), "s.mzstatic.com.", 1);
    check("trailing dot FQDN, uppercase host",   mz_dns, sizeof(mz_dns), "S.MZSTATIC.COM.", 1);
    check("trailing dot FQDN vs other name",     mz_dns, sizeof(mz_dns), "images.apple.com.", 0);
    check("trailing dot FQDN, name mismatch",    mz_dns, sizeof(mz_dns), "x.mzstatic.com.", 0);
    check("two trailing dots fail closed",       mz_dns, sizeof(mz_dns), "s.mzstatic.com..", 0);
    check("double-dotted IP vs iPAddress",       direct_v4, sizeof(direct_v4), "1.1.1.1..", 0);
    check("double-dotted IP vs dNSName",         ip_in_dns, sizeof(ip_in_dns), "1.1.1.1..", 0);
    check("lone dot host fails closed",          mz_dns, sizeof(mz_dns), ".", 0);
    check("trailing dot wildcard host match",    wild_dns, sizeof(wild_dns), "www.example.com.", 1);
    check("trailing dot IPv4 vs iPAddress",      direct_v4, sizeof(direct_v4), "1.1.1.1.", 1);
    check("trailing dot IPv4 vs wrong iPAddress", direct_v4, sizeof(direct_v4), "1.1.1.2.", 0);
    check("trailing dot IPv4 vs dNSName",        ip_in_dns, sizeof(ip_in_dns), "1.1.1.1.", 0);

    /* 8. tls12HostnameLen: feeds the ClientHello server_name length too */
    check_len("len: plain host unchanged",        "s.mzstatic.com", 14);
    check_len("len: sole trailing dot stripped",  "s.mzstatic.com.", 14);
    check_len("len: double trailing dot untouched", "s.mzstatic.com..", 16);
    check_len("len: interior dots irrelevant",    ".s.mzstatic.com.", 15);
    check_len("len: two dots only untouched",     "..", 2);
    check_len("len: single label dot stripped",   "a.", 1);
    check_len("len: IPv4 literal trailing dot",   "17.253.13.140.", 13);
    check_len("len: IPv4 double dot untouched",   "17.253.13.140..", 15);
    check_len("len: lone dot stays 1",            ".", 1);
    check_len("len: empty stays 0",               "", 0);
    if (tls12HostnameLen(NULL, 5) != 0) { printf("FAIL %-45s\n", "len: NULL name -> 0"); fails++; }
    else printf("ok   len: NULL name -> 0\n");

    /* 9. Malformed / truncated / non-SEQUENCE DER fails closed */
    const unsigned char non_seq[] = { 0x87, 0x04, 1, 1, 1, 1 };
    const unsigned char trunc_seq[] = { 0x30, 0x20, 0x87, 0x04, 1, 1, 1, 1 };
    const unsigned char trunc_elem[] = { 0x30, 0x05, 0x87, 0x04, 1, 1, 1 };
    check("non-SEQUENCE rejected",      non_seq, sizeof(non_seq), "1.1.1.1", 0);
    check("overrunning SEQUENCE",       trunc_seq, sizeof(trunc_seq), "1.1.1.1", 0);
    check("overrunning element",        trunc_elem, sizeof(trunc_elem), "1.1.1.1", 0);
    check("empty buffer",               direct_v4, 0, "1.1.1.1", 0);

    printf(fails ? "FAILED (%d)\n" : "PASS\n", fails);
    return fails != 0;
}
