/*
 * tls_probe.c — SecureTransport HTTPS batch probe for Mac OS X 10.6.8.
 *
 * Exercises the real system Security.framework (SecureTransport + SecTrust),
 * NOT stock /usr/bin/curl (which links OpenSSL 0.9.8y directly).
 *
 * Key properties:
 *   - fork()-per-host worker pool so children inherit no CSSM/securityd handles,
 *     each host gets a clean process-wide session cache (true full handshake),
 *     crashes/hangs are isolated, and hard timeouts SIGKILL cleanly.
 *   - Strict SecureTransport I/O callback contract: non-blocking sockets with
 *     select() deadlines; ANY short read/write returns errSSLWouldBlock with
 *     *len = actual bytes transferred (never noErr on a short transfer).
 *   - CFNetwork-equivalent trust evaluation: calls SSLCopyPeerTrust() +
 *     SecTrustEvaluate() because SSLSetEnableCertVerify() is a no-op in the
 *     10.6.8 TLS 1.2 backport.
 *   - Dynamically queries SSLInternalGetNegotiatedExtensions via dlsym() so
 *     the same binary runs on pre-patch (ems=-1 ri=-1) and post-patch builds.
 *   - Reports the client architecture (x86_64 / i386) in its output, so a
 *     run can be pinned to one (tools/interop_matrix.sh --arch).
 *
 * Build on 10.6.8:
 *   /Developer/usr/bin/llvm-gcc-4.2 -arch x86_64 -mmacosx-version-min=10.6 \
 *       -std=gnu99 -O2 -Wall -o tls_probe tools/tls_probe.c \
 *       -framework Security -framework CoreFoundation
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <dlfcn.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <netdb.h>
#include <arpa/inet.h>

#include <CoreFoundation/CoreFoundation.h>
#include <Security/SecureTransport.h>
#include <Security/SecTrust.h>

#ifndef kTLSProtocol11
#define kTLSProtocol11 ((SSLProtocol)7)
#endif
#ifndef kTLSProtocol12
#define kTLSProtocol12 ((SSLProtocol)8)
#endif

typedef OSStatus (*SSLInternalGetNegotiatedExtensions_fn)(
    SSLContextRef ctx, Boolean *ems, Boolean *secureRenegotiation);
typedef OSStatus (*SSLGetResumableSessionInfo_fn)(
    SSLContextRef ctx, Boolean *wasResumed, void *sessionID, size_t *sessionIDLength);
typedef OSStatus (*SSLSetProtocolVersionMax_fn)(
    SSLContextRef ctx, SSLProtocol maxVersion);

static SSLInternalGetNegotiatedExtensions_fn pGetNegExt = NULL;
static SSLGetResumableSessionInfo_fn         pGetResumable = NULL;
static SSLSetProtocolVersionMax_fn           pSetProtoMax = NULL;
static const char                           *g_arch = "unknown";

typedef struct {
    int         jobs;
    int         port;
    int         connect_timeout;
    int         handshake_timeout;
    int         http_timeout;
    int         hard_timeout;
    int         no_http;
    int         no_trust;
    int         full_body;
    int         resume_count;
    int         max_proto;
    int         json_out;
    const char *http_path;
    const char *http_method;
} Config;

typedef struct {
    int    fd;
    double deadline;
    int    timed_out;
    int    last_errno;
} Conn;

typedef struct {
    char     host[256];
    char     status[32];
    OSStatus osstatus;
    int      protocol;
    uint32_t cipher;
    int      ems;
    int      ri;
    long     ms;
    int      resumed;
    int      http_status;
    size_t   http_bytes;
    int      trust_result;
    OSStatus trust_err;
    char     ip[64];
    int      sys_errno;
} ProbeResult;

static double now_sec(void)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (double)tv.tv_sec + (double)tv.tv_usec / 1000000.0;
}

static const char *ssl_errname(OSStatus err)
{
    switch (err) {
        case 0:     return "noErr";
        case -9800: return "errSSLProtocol";
        case -9801: return "errSSLNegotiation";
        case -9802: return "errSSLFatalAlert";
        case -9803: return "errSSLWouldBlock";
        case -9804: return "errSSLSessionNotFound";
        case -9805: return "errSSLClosedGraceful";
        case -9806: return "errSSLClosedAbort";
        case -9807: return "errSSLXCertChainInvalid";
        case -9808: return "errSSLBadCert";
        case -9809: return "errSSLCrypto";
        case -9810: return "errSSLInternal";
        case -9811: return "errSSLModuleAttach";
        case -9812: return "errSSLUnknownRootCert";
        case -9813: return "errSSLNoRootCert";
        case -9814: return "errSSLCertExpired";
        case -9815: return "errSSLCertNotYetValid";
        case -9816: return "errSSLClosedNoNotify";
        case -9817: return "errSSLBufferOverflow";
        case -9818: return "errSSLBadCipherSuite";
        case -9819: return "errSSLPeerUnexpectedMsg";
        case -9820: return "errSSLPeerBadRecordMac";
        case -9821: return "errSSLPeerDecryptionFail";
        case -9822: return "errSSLPeerRecordOverflow";
        case -9823: return "errSSLPeerDecompressFail";
        case -9824: return "errSSLPeerHandshakeFail";
        case -9825: return "errSSLPeerBadCert";
        case -9826: return "errSSLPeerUnsupportedCert";
        case -9827: return "errSSLPeerCertRevoked";
        case -9828: return "errSSLPeerCertExpired";
        case -9829: return "errSSLPeerCertUnknown";
        case -9830: return "errSSLIllegalParam";
        case -9831: return "errSSLPeerUnknownCA";
        case -9832: return "errSSLPeerAccessDenied";
        case -9833: return "errSSLPeerDecodeError";
        case -9834: return "errSSLPeerDecryptError";
        case -9835: return "errSSLPeerExportRestriction";
        case -9836: return "errSSLPeerProtocolVersion";
        case -9837: return "errSSLPeerInsufficientSecurity";
        case -9838: return "errSSLPeerInternalError";
        case -9839: return "errSSLPeerUserCancelled";
        case -9840: return "errSSLPeerNoRenegotiation";
        case -9841: return "errSSLServerAuthCompleted";
        case -9842: return "errSSLClientCertRequested";
        case -9843: return "errSSLHostNameMismatch";
        case -9844: return "errSSLConnectionRefused";
        case -9845: return "errSSLDecryptionFail";
        case -9846: return "errSSLBadRecordMac";
        case -9847: return "errSSLRecordOverflow";
        case -9848: return "errSSLBadConfiguration";
        default:    return "errSSLOther";
    }
}

static const char *proto_name(int p)
{
    switch (p) {
        case 2: return "SSLv2";
        case 3: return "SSLv3";
        case 4: return "TLS1.0";
        case 7: return "TLS1.1";
        case 8: return "TLS1.2";
        default: return "none";
    }
}

static const char *trust_name(int r)
{
    switch (r) {
        case -1: return "skipped";
        case kSecTrustResultInvalid:                return "invalid";
        case kSecTrustResultProceed:                return "proceed";
        case kSecTrustResultConfirm:                return "confirm";
        case kSecTrustResultDeny:                   return "deny";
        case kSecTrustResultUnspecified:            return "unspecified";
        case kSecTrustResultRecoverableTrustFailure:return "recoverable_fail";
        case kSecTrustResultFatalTrustFailure:      return "fatal_fail";
        case kSecTrustResultOtherError:             return "other_error";
        default: return "unknown";
    }
}

static int wait_fd(Conn *c, int for_write)
{
    for (;;) {
        double rem = c->deadline - now_sec();
        if (rem <= 0.0) {
            c->timed_out = 1;
            return -1;
        }
        struct timeval tv;
        tv.tv_sec  = (time_t)rem;
        tv.tv_usec = (suseconds_t)((rem - (double)tv.tv_sec) * 1000000.0);
        if (tv.tv_sec == 0 && tv.tv_usec < 1000) tv.tv_usec = 1000;

        fd_set set;
        FD_ZERO(&set);
        FD_SET(c->fd, &set);
        int rc = select(c->fd + 1, for_write ? NULL : &set,
                        for_write ? &set : NULL, NULL, &tv);
        if (rc > 0) return 0;
        if (rc == 0) {
            c->timed_out = 1;
            return -1;
        }
        if (errno == EINTR) continue;
        c->last_errno = errno;
        return -2;
    }
}

/*
 * SecureTransport I/O callbacks.
 * CRITICAL CONTRACT: whenever fewer bytes than requested (*len) are
 * transferred, set *len = actual and return errSSLWouldBlock. Returning
 * noErr on a short read corrupts SSLReadRecord on records > 4096 bytes.
 */
static OSStatus ssl_read(SSLConnectionRef ref, void *data, size_t *len)
{
    Conn *c = (Conn *)(intptr_t)ref;
    size_t want = *len;
    if (want == 0) return noErr;

    for (;;) {
        ssize_t n = read(c->fd, data, want);
        if (n > 0) {
            *len = (size_t)n;
            return ((size_t)n < want) ? errSSLWouldBlock : noErr;
        }
        if (n == 0) {
            *len = 0;
            return errSSLClosedGraceful;
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            int w = wait_fd(c, 0);
            if (w == 0) continue;
            *len = 0;
            return (w == -1) ? errSSLWouldBlock : errSSLClosedAbort;
        }
        c->last_errno = errno;
        *len = 0;
        return errSSLClosedAbort;
    }
}

static OSStatus ssl_write(SSLConnectionRef ref, const void *data, size_t *len)
{
    Conn *c = (Conn *)(intptr_t)ref;
    size_t want = *len;
    if (want == 0) return noErr;

    for (;;) {
        ssize_t n = write(c->fd, data, want);
        if (n > 0) {
            *len = (size_t)n;
            return ((size_t)n < want) ? errSSLWouldBlock : noErr;
        }
        if (n == 0) {
            *len = 0;
            return errSSLClosedAbort;
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            int w = wait_fd(c, 1);
            if (w == 0) continue;
            *len = 0;
            return (w == -1) ? errSSLWouldBlock : errSSLClosedAbort;
        }
        c->last_errno = errno;
        *len = 0;
        return errSSLClosedAbort;
    }
}

static int tcp_connect_nonblock(const char *host, int port, int timeout_sec,
                                char *ip_out, size_t ip_sz,
                                int *is_dns_err, int *err_out)
{
    struct addrinfo hints, *res = NULL, *r;
    char portbuf[16];
    snprintf(portbuf, sizeof(portbuf), "%d", port);

    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_INET; /* avoid broken IPv6 delays on 10.6 LANs; fallback below */
    hints.ai_socktype = SOCK_STREAM;

    int gai = getaddrinfo(host, portbuf, &hints, &res);
    if (gai != 0) {
        hints.ai_family = AF_UNSPEC;
        gai = getaddrinfo(host, portbuf, &hints, &res);
    }
    if (gai != 0 || !res) {
        *is_dns_err = 1;
        *err_out = gai;
        return -1;
    }
    *is_dns_err = 0;

    int fd = -1;
    int last_err = ETIMEDOUT;
    double overall_end = now_sec() + (double)timeout_sec;

    for (r = res; r != NULL; r = r->ai_next) {
        double rem = overall_end - now_sec();
        if (rem <= 0.0) { last_err = ETIMEDOUT; break; }

        fd = socket(r->ai_family, r->ai_socktype, r->ai_protocol);
        if (fd < 0) { last_err = errno; continue; }

        int flags = fcntl(fd, F_GETFL, 0);
        if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);

        if (r->ai_family == AF_INET) {
            struct sockaddr_in *sin = (struct sockaddr_in *)r->ai_addr;
            inet_ntop(AF_INET, &sin->sin_addr, ip_out, (socklen_t)ip_sz);
        } else if (r->ai_family == AF_INET6) {
            struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)r->ai_addr;
            inet_ntop(AF_INET6, &sin6->sin6_addr, ip_out, (socklen_t)ip_sz);
        }

        int rc = connect(fd, r->ai_addr, r->ai_addrlen);
        if (rc == 0) {
            freeaddrinfo(res);
            return fd;
        }
        if (errno == EINPROGRESS) {
            for (;;) {
                rem = overall_end - now_sec();
                if (rem <= 0.0) { last_err = ETIMEDOUT; break; }
                struct timeval tv;
                tv.tv_sec  = (time_t)rem;
                tv.tv_usec = (suseconds_t)((rem - (double)tv.tv_sec) * 1000000.0);
                fd_set wset;
                FD_ZERO(&wset);
                FD_SET(fd, &wset);
                int s = select(fd + 1, NULL, &wset, NULL, &tv);
                if (s > 0) {
                    int soerr = 0;
                    socklen_t solen = sizeof(soerr);
                    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &solen) == 0 && soerr == 0) {
                        freeaddrinfo(res);
                        return fd;
                    }
                    last_err = soerr ? soerr : ECONNREFUSED;
                    break;
                }
                if (s == 0) { last_err = ETIMEDOUT; break; }
                if (errno == EINTR) continue;
                last_err = errno;
                break;
            }
        } else {
            last_err = errno;
        }
        close(fd);
        fd = -1;
    }

    freeaddrinfo(res);
    *err_out = last_err;
    return -1;
}

static void probe_one_conn(const Config *cfg, const char *host, int set_peer_id,
                           ProbeResult *out)
{
    double t0 = now_sec();
    memset(out, 0, sizeof(*out));
    snprintf(out->host, sizeof(out->host), "%s", host);
    snprintf(out->status, sizeof(out->status), "handshake_fail");
    snprintf(out->ip, sizeof(out->ip), "-");
    out->ems = -1;
    out->ri  = -1;
    out->trust_result = -1;

    int is_dns = 0, cerr = 0;
    int fd = tcp_connect_nonblock(host, cfg->port, cfg->connect_timeout,
                                  out->ip, sizeof(out->ip), &is_dns, &cerr);
    if (fd < 0) {
        snprintf(out->status, sizeof(out->status), "%s", is_dns ? "dns_fail" : "tcp_fail");
        out->sys_errno = cerr;
        out->ms = (long)((now_sec() - t0) * 1000.0);
        return;
    }

    Conn conn;
    memset(&conn, 0, sizeof(conn));
    conn.fd = fd;
    conn.deadline = now_sec() + (double)cfg->handshake_timeout;

    SSLContextRef ctx = NULL;
    OSStatus err = SSLNewContext(false, &ctx);
    if (err != noErr || !ctx) {
        out->osstatus = err;
        snprintf(out->status, sizeof(out->status), "handshake_fail");
        close(fd);
        out->ms = (long)((now_sec() - t0) * 1000.0);
        return;
    }

    SSLSetIOFuncs(ctx, ssl_read, ssl_write);
    SSLSetConnection(ctx, (SSLConnectionRef)(intptr_t)&conn);
    SSLSetPeerDomainName(ctx, host, strlen(host));
    SSLSetEnableCertVerify(ctx, true);

    if (set_peer_id) {
        SSLSetPeerID(ctx, host, strlen(host));
    }
    if (cfg->max_proto > 0 && pSetProtoMax) {
        pSetProtoMax(ctx, (SSLProtocol)cfg->max_proto);
    }

    do {
        err = SSLHandshake(ctx);
    } while (err == errSSLWouldBlock && !conn.timed_out && now_sec() < conn.deadline);

    SSLProtocol negProto = kSSLProtocolUnknown;
    SSLCipherSuite negCipher = 0;
    SSLGetNegotiatedProtocolVersion(ctx, &negProto);
    SSLGetNegotiatedCipher(ctx, &negCipher);
    out->protocol = (int)negProto;
    out->cipher   = (uint32_t)negCipher;
    out->osstatus = err;

    if (pGetNegExt) {
        Boolean ems = false, ri = false;
        if (pGetNegExt(ctx, &ems, &ri) == noErr) {
            out->ems = ems ? 1 : 0;
            out->ri  = ri  ? 1 : 0;
        }
    }

    if (err == errSSLWouldBlock || conn.timed_out) {
        snprintf(out->status, sizeof(out->status), "timeout");
        out->sys_errno = conn.last_errno;
        goto cleanup;
    }
    if (err != noErr) {
        snprintf(out->status, sizeof(out->status), "handshake_fail");
        out->sys_errno = conn.last_errno;
        goto cleanup;
    }

    if (pGetResumable) {
        Boolean wasResumed = false;
        unsigned char sid[64];
        size_t sidLen = sizeof(sid);
        if (pGetResumable(ctx, &wasResumed, sid, &sidLen) == noErr) {
            out->resumed = wasResumed ? 1 : 0;
        }
    }

    if (!cfg->no_trust) {
        SecTrustRef trust = NULL;
        OSStatus terr = SSLCopyPeerTrust(ctx, &trust);
        if (terr == noErr && trust != NULL) {
            SecTrustResultType tres = kSecTrustResultInvalid;
            terr = SecTrustEvaluate(trust, &tres);
            if (terr == noErr) {
                out->trust_result = (int)tres;
                OSStatus cssmErr = 0;
                if (SecTrustGetCssmResultCode(trust, &cssmErr) == noErr) {
                    out->trust_err = cssmErr;
                }
            } else {
                out->trust_result = kSecTrustResultOtherError;
                out->trust_err = terr;
            }
            CFRelease(trust);
        } else {
            out->trust_result = kSecTrustResultOtherError;
            out->trust_err = terr;
        }
    }

    if (!cfg->no_http) {
        conn.deadline = now_sec() + (double)cfg->http_timeout;
        conn.timed_out = 0;
        char req[1024];
        int reqlen = snprintf(req, sizeof(req),
            "%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: tls_probe/1.0\r\nConnection: close\r\n\r\n",
            cfg->http_method, cfg->http_path, host);
        if (reqlen < 0 || (size_t)reqlen >= sizeof(req)) {
            snprintf(out->status, sizeof(out->status), "http_fail");
            goto cleanup;
        }

        size_t off = 0;
        OSStatus werr = noErr;
        while (off < (size_t)reqlen) {
            size_t processed = 0;
            werr = SSLWrite(ctx, req + off, (size_t)reqlen - off, &processed);
            off += processed;
            if (werr == errSSLWouldBlock && !conn.timed_out && now_sec() < conn.deadline)
                continue;
            if (werr != noErr) break;
        }
        if (werr != noErr) {
            out->osstatus = werr;
            snprintf(out->status, sizeof(out->status),
                     (werr == errSSLWouldBlock || conn.timed_out) ? "http_timeout" : "http_fail");
            goto cleanup;
        }

        char header_buf[8192];
        size_t header_len = 0;
        char chunk[4096];
        int got_status = 0;
        int got_headers = 0;
        size_t body_bytes = 0;
        OSStatus rerr = noErr;

        for (;;) {
            size_t got = 0;
            rerr = SSLRead(ctx, chunk, sizeof(chunk), &got);
            if (got > 0) {
                if (!got_headers) {
                    size_t copy = got;
                    if (header_len + copy >= sizeof(header_buf))
                        copy = sizeof(header_buf) - 1 - header_len;
                    if (copy > 0) {
                        memcpy(header_buf + header_len, chunk, copy);
                        header_len += copy;
                        header_buf[header_len] = '\0';
                    }
                    if (!got_status) {
                        char *sp = strchr(header_buf, ' ');
                        if (sp && isdigit((unsigned char)sp[1])) {
                            out->http_status = atoi(sp + 1);
                            got_status = 1;
                        }
                    }
                    char *hend = strstr(header_buf, "\r\n\r\n");
                    size_t sep_len = 4;
                    if (!hend) {
                        hend = strstr(header_buf, "\n\n");
                        sep_len = 2;
                    }
                    if (hend) {
                        got_headers = 1;
                        size_t hdr_total = (size_t)((hend + sep_len) - header_buf);
                        if (header_len > hdr_total) {
                            body_bytes += header_len - hdr_total;
                        }
                        if (got > copy) {
                            body_bytes += (got - copy);
                        }
                    }
                } else {
                    body_bytes += got;
                }
                if (!cfg->full_body && got_status) {
                    rerr = noErr;
                    break;
                }
            }
            if (rerr == errSSLWouldBlock) {
                if (conn.timed_out || now_sec() >= conn.deadline) break;
                continue;
            }
            if (rerr == errSSLClosedGraceful || rerr == errSSLClosedNoNotify) {
                if (got_status) rerr = noErr;
                break;
            }
            if (rerr != noErr) break;
        }

        /* Re-query extensions after HTTP in case /reneg triggered a renegotiation. */
        if (pGetNegExt) {
            Boolean ems = false, ri = false;
            if (pGetNegExt(ctx, &ems, &ri) == noErr) {
                out->ems = ems ? 1 : 0;
                out->ri  = ri  ? 1 : 0;
            }
        }

        out->http_bytes = body_bytes;
        if (rerr != noErr) {
            out->osstatus = rerr;
            snprintf(out->status, sizeof(out->status),
                     (rerr == errSSLWouldBlock || conn.timed_out) ? "http_timeout" : "http_fail");
            goto cleanup;
        }
    }

    snprintf(out->status, sizeof(out->status), "ok");

cleanup:
    SSLClose(ctx);
    SSLDisposeContext(ctx);
    close(fd);
    out->ms = (long)((now_sec() - t0) * 1000.0);
}

static void json_escape(const char *src, char *dst, size_t dst_sz)
{
    size_t j = 0;
    if (dst_sz == 0) return;
    for (size_t i = 0; src[i] != '\0' && j + 1 < dst_sz; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') {
            if (j + 2 >= dst_sz) break;
            dst[j++] = '\\';
            dst[j++] = (char)c;
        } else if (c < 0x20 || c == 0x7f) {
            if (j + 6 >= dst_sz) break;
            j += (size_t)snprintf(dst + j, dst_sz - j, "\\u%04x", (unsigned)c);
        } else {
            dst[j++] = (char)c;
        }
    }
    dst[j] = '\0';
}

static void format_result(const ProbeResult *r, int json_out, char *buf, size_t sz)
{
    if (json_out) {
        char host_esc[512], ip_esc[128];
        json_escape(r->host, host_esc, sizeof(host_esc));
        json_escape(r->ip, ip_esc, sizeof(ip_esc));
        snprintf(buf, sz,
            "{\"host\":\"%s\",\"status\":\"%s\",\"osstatus\":%d,\"errname\":\"%s\","
            "\"protocol\":\"%s\",\"cipher\":\"0x%04X\",\"ems\":%d,\"ri\":%d,"
            "\"ms\":%ld,\"resumed\":%d,\"http_status\":%d,\"http_bytes\":%lu,"
            "\"trust_result\":\"%s\",\"trust_err\":%d,\"ip\":\"%s\",\"errno\":%d,"
            "\"arch\":\"%s\"}\n",
            host_esc, r->status, (int)r->osstatus, ssl_errname(r->osstatus),
            proto_name(r->protocol), (unsigned)r->cipher, r->ems, r->ri,
            r->ms, r->resumed, r->http_status, (unsigned long)r->http_bytes,
            trust_name(r->trust_result), (int)r->trust_err, ip_esc, r->sys_errno,
            g_arch);
    } else {
        snprintf(buf, sz,
            "%s\t%s\t%d\t%s\t%s\t0x%04X\t%d\t%d\t%ld\t%d\t%d\t%lu\t%s\t%d\t%s\t%d\n",
            r->host, r->status, (int)r->osstatus, ssl_errname(r->osstatus),
            proto_name(r->protocol), (unsigned)r->cipher, r->ems, r->ri,
            r->ms, r->resumed, r->http_status, (unsigned long)r->http_bytes,
            trust_name(r->trust_result), (int)r->trust_err, r->ip, r->sys_errno);
    }
}

static void run_child(const Config *cfg, const char *host, int write_fd)
{
    signal(SIGPIPE, SIG_IGN);

    ProbeResult res;
    int iters = (cfg->resume_count > 1) ? cfg->resume_count : 1;
    int use_peer_id = (cfg->resume_count > 1);

    for (int i = 0; i < iters; i++) {
        probe_one_conn(cfg, host, use_peer_id, &res);
        if (strcmp(res.status, "ok") != 0) break;
    }

    char line[1024];
    format_result(&res, cfg->json_out, line, sizeof(line));
    size_t len = strlen(line);
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(write_fd, line + off, len - off);
        if (n <= 0) break;
        off += (size_t)n;
    }
    close(write_fd);
    _exit(strcmp(res.status, "ok") == 0 ? 0 : 1);
}

typedef struct {
    int    active;
    pid_t  pid;
    int    fd;
    char   host[256];
    double start;
    double deadline;
    char   buf[1024];
    size_t len;
} Slot;

static void emit_synthetic(const char *host, const char *status, long ms, int sig_or_err, int json_out)
{
    ProbeResult r;
    memset(&r, 0, sizeof(r));
    snprintf(r.host, sizeof(r.host), "%s", host);
    snprintf(r.status, sizeof(r.status), "%s", status);
    snprintf(r.ip, sizeof(r.ip), "-");
    r.ems = -1;
    r.ri  = -1;
    r.trust_result = -1;
    r.ms = ms;
    r.sys_errno = sig_or_err;
    char line[1024];
    format_result(&r, json_out, line, sizeof(line));
    fputs(line, stdout);
    fflush(stdout);
}

static char **read_hosts(FILE *fp, size_t *count_out)
{
    size_t cap = 256, n = 0;
    char **list = (char **)malloc(cap * sizeof(char *));
    char line[512];
    if (!list) return NULL;

    while (fgets(line, sizeof(line), fp)) {
        char *p = line;
        char *dup;
        while (*p && isspace((unsigned char)*p)) p++;
        if (*p == '\0' || *p == '#') continue;
        char *end = p + strlen(p);
        while (end > p && isspace((unsigned char)end[-1])) *--end = '\0';
        /* If CSV "rank,domain" format, accept the domain after the comma */
        char *comma = strchr(p, ',');
        if (comma) p = comma + 1;
        if (*p == '\0') continue;

        if (n == cap) {
            cap *= 2;
            char **nl = (char **)realloc(list, cap * sizeof(char *));
            if (!nl) goto oom;
            list = nl;
        }
        dup = strdup(p);
        if (!dup) goto oom;
        list[n++] = dup;
    }
    *count_out = n;
    return list;

oom:
    /* Allocation failure: never return a partial list -- the regression gate
     * must not silently probe a subset of the requested hosts. */
    fprintf(stderr, "tls_probe: out of memory while reading hosts\n");
    while (n > 0) free(list[--n]);
    free(list);
    *count_out = 0;
    return NULL;
}

static void usage(const char *prog)
{
    fprintf(stderr,
        "Usage: %s [options] < hosts.txt\n"
        "  --jobs N              Concurrent forked workers (default 8, max 64)\n"
        "  --port P              TCP port (default 443)\n"
        "  --connect-timeout S   TCP connect timeout seconds (default 8)\n"
        "  --handshake-timeout S TLS handshake timeout seconds (default 12)\n"
        "  --http-timeout S      HTTP exchange timeout seconds (default 8)\n"
        "  --hard-timeout S      Hard kill timeout per host seconds (default 30)\n"
        "  --no-http             Skip HTTP request after handshake\n"
        "  --no-trust            Skip SecTrustEvaluate after handshake\n"
        "  --http-path PATH      HTTP request path (default /)\n"
        "  --method M            HTTP method HEAD|GET (default HEAD)\n"
        "  --full-body           Read full HTTP response body (sets GET unless --method given)\n"
        "  --resume K            Run K sequential connections sharing peerID per host\n"
        "  --max-proto 4|7|8     Call SSLSetProtocolVersionMax (4=TLS1.0 7=TLS1.1 8=TLS1.2)\n"
        "  --json                Emit JSONL instead of TSV\n",
        prog);
}

int main(int argc, char **argv)
{
    Config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.jobs              = 8;
    cfg.port              = 443;
    cfg.connect_timeout   = 8;
    cfg.handshake_timeout = 12;
    cfg.http_timeout      = 8;
    cfg.hard_timeout      = 30;
    cfg.http_path         = "/";
    cfg.http_method       = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--jobs") == 0 && i + 1 < argc) cfg.jobs = atoi(argv[++i]);
        else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) cfg.port = atoi(argv[++i]);
        else if (strcmp(argv[i], "--connect-timeout") == 0 && i + 1 < argc) cfg.connect_timeout = atoi(argv[++i]);
        else if (strcmp(argv[i], "--handshake-timeout") == 0 && i + 1 < argc) cfg.handshake_timeout = atoi(argv[++i]);
        else if (strcmp(argv[i], "--http-timeout") == 0 && i + 1 < argc) cfg.http_timeout = atoi(argv[++i]);
        else if (strcmp(argv[i], "--hard-timeout") == 0 && i + 1 < argc) cfg.hard_timeout = atoi(argv[++i]);
        else if (strcmp(argv[i], "--no-http") == 0) cfg.no_http = 1;
        else if (strcmp(argv[i], "--no-trust") == 0) cfg.no_trust = 1;
        else if (strcmp(argv[i], "--full-body") == 0) cfg.full_body = 1;
        else if (strcmp(argv[i], "--http-path") == 0 && i + 1 < argc) cfg.http_path = argv[++i];
        else if (strcmp(argv[i], "--method") == 0 && i + 1 < argc) cfg.http_method = argv[++i];
        else if (strcmp(argv[i], "--resume") == 0 && i + 1 < argc) cfg.resume_count = atoi(argv[++i]);
        else if (strcmp(argv[i], "--max-proto") == 0 && i + 1 < argc) cfg.max_proto = atoi(argv[++i]);
        else if (strcmp(argv[i], "--json") == 0) cfg.json_out = 1;
        else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            usage(argv[0]);
            return 0;
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            usage(argv[0]);
            return 2;
        }
    }

    if (!cfg.http_method) {
        cfg.http_method = cfg.full_body ? "GET" : "HEAD";
    }
    if (cfg.jobs < 1) cfg.jobs = 1;
    if (cfg.jobs > 64) cfg.jobs = 64;

    pGetNegExt    = (SSLInternalGetNegotiatedExtensions_fn)dlsym(RTLD_DEFAULT, "SSLInternalGetNegotiatedExtensions");
    pGetResumable = (SSLGetResumableSessionInfo_fn)dlsym(RTLD_DEFAULT, "SSLGetResumableSessionInfo");
    pSetProtoMax  = (SSLSetProtocolVersionMax_fn)dlsym(RTLD_DEFAULT, "SSLSetProtocolVersionMax");

    signal(SIGPIPE, SIG_IGN);

    size_t nhosts = 0;
    char **hosts = read_hosts(stdin, &nhosts);
    if (!hosts) return 2;

#if defined(__x86_64__)
    g_arch = "x86_64";
#elif defined(__i386__)
    g_arch = "i386";
#elif defined(__aarch64__)
    g_arch = "arm64";
#else
    g_arch = "unknown";
#endif

    if (!cfg.json_out) {
        printf("# tls_probe 1.0 arch=%s ems_api=%d\n", g_arch, pGetNegExt ? 1 : 0);
        printf("host\tstatus\tosstatus\terrname\tprotocol\tcipher\tems\tri\tms\tresumed\thttp_status\thttp_bytes\ttrust_result\ttrust_err\tip\terrno\n");
        fflush(stdout);
    }

    Slot *slots = (Slot *)calloc((size_t)cfg.jobs, sizeof(Slot));
    if (!slots) return 2;

    size_t next_host = 0;
    int running = 0;
    size_t completed = 0;

    while (next_host < nhosts || running > 0) {
        while (running < cfg.jobs && next_host < nhosts) {
            int sidx = -1;
            for (int i = 0; i < cfg.jobs; i++) {
                if (!slots[i].active) { sidx = i; break; }
            }
            if (sidx < 0) break;

            int pfd[2];
            if (pipe(pfd) != 0) {
                emit_synthetic(hosts[next_host], "crash", 0, errno, cfg.json_out);
                next_host++;
                completed++;
                continue;
            }
            pid_t pid = fork();
            if (pid < 0) {
                close(pfd[0]); close(pfd[1]);
                emit_synthetic(hosts[next_host], "crash", 0, errno, cfg.json_out);
                next_host++;
                completed++;
                continue;
            }
            if (pid == 0) {
                close(pfd[0]);
                for (int j = 0; j < cfg.jobs; j++) {
                    if (slots[j].active && slots[j].fd >= 0) close(slots[j].fd);
                }
                run_child(&cfg, hosts[next_host], pfd[1]);
            }
            close(pfd[1]);
            int fl = fcntl(pfd[0], F_GETFL, 0);
            if (fl >= 0) fcntl(pfd[0], F_SETFL, fl | O_NONBLOCK);

            slots[sidx].active   = 1;
            slots[sidx].pid      = pid;
            slots[sidx].fd       = pfd[0];
            slots[sidx].start    = now_sec();
            slots[sidx].deadline = slots[sidx].start + (double)cfg.hard_timeout;
            slots[sidx].len      = 0;
            snprintf(slots[sidx].host, sizeof(slots[sidx].host), "%s", hosts[next_host]);
            running++;
            next_host++;
        }

        if (running == 0) break;

        fd_set rset;
        FD_ZERO(&rset);
        int maxfd = -1;
        for (int i = 0; i < cfg.jobs; i++) {
            if (slots[i].active && slots[i].fd >= 0) {
                FD_SET(slots[i].fd, &rset);
                if (slots[i].fd > maxfd) maxfd = slots[i].fd;
            }
        }
        struct timeval tv;
        tv.tv_sec = 0;
        tv.tv_usec = 200000;
        if (maxfd >= 0) {
            select(maxfd + 1, &rset, NULL, NULL, &tv);
        } else {
            usleep(50000);
        }

        double now = now_sec();
        for (int i = 0; i < cfg.jobs; i++) {
            if (!slots[i].active) continue;

            if (slots[i].fd >= 0 && FD_ISSET(slots[i].fd, &rset)) {
                ssize_t n = read(slots[i].fd, slots[i].buf + slots[i].len,
                                 sizeof(slots[i].buf) - 1 - slots[i].len);
                if (n > 0) {
                    slots[i].len += (size_t)n;
                    slots[i].buf[slots[i].len] = '\0';
                } else if (n == 0 || (n < 0 && errno != EAGAIN && errno != EINTR)) {
                    close(slots[i].fd);
                    slots[i].fd = -1;
                }
            }

            int wstatus = 0;
            pid_t wp = waitpid(slots[i].pid, &wstatus, WNOHANG);
            if (wp == 0 && now >= slots[i].deadline) {
                kill(slots[i].pid, SIGKILL);
                waitpid(slots[i].pid, &wstatus, 0);
                if (slots[i].fd >= 0) { close(slots[i].fd); slots[i].fd = -1; }
                emit_synthetic(slots[i].host, "timeout",
                               (long)((now - slots[i].start) * 1000.0), ETIMEDOUT, cfg.json_out);
                slots[i].active = 0;
                running--;
                completed++;
                continue;
            }
            if (wp > 0) {
                /* Drain any remaining bytes on the pipe */
                if (slots[i].fd >= 0) {
                    for (;;) {
                        ssize_t n = read(slots[i].fd, slots[i].buf + slots[i].len,
                                         sizeof(slots[i].buf) - 1 - slots[i].len);
                        if (n > 0) {
                            slots[i].len += (size_t)n;
                            slots[i].buf[slots[i].len] = '\0';
                        } else {
                            break;
                        }
                    }
                    close(slots[i].fd);
                    slots[i].fd = -1;
                }
                if (slots[i].len > 0) {
                    fwrite(slots[i].buf, 1, slots[i].len, stdout);
                    if (slots[i].buf[slots[i].len - 1] != '\n') fputc('\n', stdout);
                    fflush(stdout);
                } else if (WIFSIGNALED(wstatus)) {
                    emit_synthetic(slots[i].host, "crash",
                                   (long)((now - slots[i].start) * 1000.0),
                                   WTERMSIG(wstatus), cfg.json_out);
                } else {
                    emit_synthetic(slots[i].host, "crash",
                                   (long)((now - slots[i].start) * 1000.0),
                                   WEXITSTATUS(wstatus), cfg.json_out);
                }
                slots[i].active = 0;
                running--;
                completed++;
                if ((completed % 200) == 0) {
                    fprintf(stderr, "[tls_probe] %lu/%lu done\n",
                            (unsigned long)completed, (unsigned long)nhosts);
                }
            }
        }
    }

    for (size_t i = 0; i < nhosts; i++) free(hosts[i]);
    free(hosts);
    free(slots);
    return 0;
}
