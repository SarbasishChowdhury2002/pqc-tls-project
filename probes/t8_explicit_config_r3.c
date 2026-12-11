/* T-8 (spec §26): explicit-configuration behavior for MLKEM768. PROBE CODE, not production code.
 *  AC-1  the default group list does not select MLKEM768
 *  AC-2  MLKEM768 negotiates only when configured on BOTH sides
 *  AC-3  a misspelled group name errors (SSL_set1_groups_list / SSL_CTX_set1_groups_list return 0) rather than silently widening
 * INFO observations (never affect the verdict): behavior after a failed call; behavior of the '?' prefix (forbidden by spec P9).
 * Self-contained: loopback TCP, in-process server thread + client. TLS 1.3 only, fixed ECDSA P-256 auth, tickets off.
 *
 * REVISION r2 (two review findings; matrix, acceptance criteria, TLS settings, certificates and INFO cases are unchanged):
 *  (1) Failure diagnostics. Every failed handshake side records SSL_get_error() and the OpenSSL error queue. M1/M2 now count as
 *      AC-2 evidence ONLY if the SERVER failure is a TLS-level failure whose queue holds SSL_R_NO_SUITABLE_KEY_SHARE or
 *      SSL_R_NO_SHARED_GROUPS (a no-shared-group failure) AND the CLIENT failure is a TLS-level failure (SSL_ERROR_SSL, i.e. it saw
 *      a TLS alert, not a timeout or socket error). Any other failure is printed and NOT counted as evidence for AC-2.
 *  (2) msg_cb() now uses sh_keyshare_group(), which checks every length against the message bounds before every read.
 * REVISION r3 (one review refinement; nothing else changed): the CLIENT must additionally have received the handshake_failure alert
 *  (SSL_R_SSLV3_ALERT_HANDSHAKE_FAILURE = SSL_AD_REASON_OFFSET 1000 + alert 40 = 1040 in OpenSSL 3.5.9). In OpenSSL 3.5.9 the server's
 *  "nothing left we can do" no-suitable-key-share failure (ssl/statem/extensions.c) sends SSL_AD_HANDSHAKE_FAILURE when the client sent a
 *  key_share extension, and SSL_AD_MISSING_EXTENSION when it did not. M1 and M2 clients always send a key_share, so handshake_failure is
 *  the expected alert; a different alert means a different failure mode and is not counted. AC-2 now also requires that NEITHER side
 *  completed the handshake. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdint.h>
#include <unistd.h>
#include <pthread.h>
#include <dlfcn.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <linux/tcp.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/crypto.h>
#include <openssl/tls1.h>

static void die(const char *m) { fprintf(stderr, "FATAL: %s\n", m); ERR_print_errors_fp(stderr); exit(2); }

static SSL_CTX *mk_ctx(int server, const char *cert, const char *key, const char *ca) {
    SSL_CTX *c = SSL_CTX_new(server ? TLS_server_method() : TLS_client_method());
    if (!c) die("SSL_CTX_new");
    if (!SSL_CTX_set_min_proto_version(c, TLS1_3_VERSION) || !SSL_CTX_set_max_proto_version(c, TLS1_3_VERSION)) die("proto");
    if (!SSL_CTX_set_ciphersuites(c, "TLS_AES_128_GCM_SHA256")) die("ciphersuites");
    if (!SSL_CTX_set1_sigalgs_list(c, "ECDSA+SHA256")) die("sigalgs");
    SSL_CTX_set_options(c, SSL_OP_NO_TICKET);
    SSL_CTX_set_session_cache_mode(c, SSL_SESS_CACHE_OFF);
    if (server) {
        SSL_CTX_set_num_tickets(c, 0);
        if (SSL_CTX_use_certificate_chain_file(c, cert) != 1) die("server cert");
        if (SSL_CTX_use_PrivateKey_file(c, key, SSL_FILETYPE_PEM) != 1) die("server key");
    } else {
        if (SSL_CTX_load_verify_locations(c, ca, NULL) != 1) die("load CA");
        SSL_CTX_set_verify(c, SSL_VERIFY_PEER, NULL);
    }
    return c;
}

/* ---- failure diagnostics (change 1) ---- */
#define MAXE 6
typedef struct { int valid; int rc; int ssl_err; int nerr_total; int nerr; unsigned long err[MAXE]; char text[MAXE][200]; } diag_t;

static const char *ssl_err_name(int e) {
    switch (e) {
    case SSL_ERROR_NONE: return "SSL_ERROR_NONE";
    case SSL_ERROR_SSL: return "SSL_ERROR_SSL";
    case SSL_ERROR_WANT_READ: return "SSL_ERROR_WANT_READ";
    case SSL_ERROR_WANT_WRITE: return "SSL_ERROR_WANT_WRITE";
    case SSL_ERROR_SYSCALL: return "SSL_ERROR_SYSCALL";
    case SSL_ERROR_ZERO_RETURN: return "SSL_ERROR_ZERO_RETURN";
    case SSL_ERROR_WANT_CONNECT: return "SSL_ERROR_WANT_CONNECT";
    case SSL_ERROR_WANT_ACCEPT: return "SSL_ERROR_WANT_ACCEPT";
    default: return "SSL_ERROR_(other)";
    }
}
/* SSL_get_error() must run BEFORE the error queue is drained, and the queue must have been empty before the I/O call. */
static void capture(diag_t *d, SSL *ssl, int r) {
    unsigned long e;
    memset(d, 0, sizeof *d);
    d->valid = 1; d->rc = r; d->ssl_err = SSL_get_error(ssl, r);
    while ((e = ERR_get_error()) != 0) {
        d->nerr_total++;
        if (d->nerr < MAXE) { d->err[d->nerr] = e; ERR_error_string_n(e, d->text[d->nerr], sizeof d->text[0]); d->nerr++; }
    }
}
static int has_reason(const diag_t *d, int reason) {
    for (int i = 0; i < d->nerr; i++)
        if (ERR_GET_LIB(d->err[i]) == ERR_LIB_SSL && ERR_GET_REASON(d->err[i]) == reason) return 1;
    return 0;
}
typedef enum { FC_NOT_FAILED = 0, FC_NO_SHARED_GROUP, FC_OTHER_TLS, FC_NON_TLS, FC_NO_DIAG } fclass_t;
static const char *fc_name(fclass_t c) {
    switch (c) {
    case FC_NOT_FAILED: return "not-failed";
    case FC_NO_SHARED_GROUP: return "NO-SHARED-GROUP";
    case FC_OTHER_TLS: return "other-TLS-failure";
    case FC_NON_TLS: return "non-TLS-failure(timeout/socket)";
    default: return "no-diagnostic-captured";
    }
}
static fclass_t classify_server(int failed, const diag_t *d) {
    if (!failed) return FC_NOT_FAILED;
    if (!d->valid) return FC_NO_DIAG;
    if (d->ssl_err != SSL_ERROR_SSL) return FC_NON_TLS;
    if (has_reason(d, SSL_R_NO_SUITABLE_KEY_SHARE) || has_reason(d, SSL_R_NO_SHARED_GROUPS)) return FC_NO_SHARED_GROUP;
    return FC_OTHER_TLS;
}
static void show_diag(const char *who, int failed, const diag_t *d) {
    if (!failed) { printf("  DIAG %-6s no failure\n", who); return; }
    if (!d->valid) { printf("  DIAG %-6s failed but no SSL I/O error was captured (the SSL call was not reached)\n", who); return; }
    printf("  DIAG %-6s rc=%d SSL_get_error=%s(%d) queued_errors=%d\n", who, d->rc, ssl_err_name(d->ssl_err), d->ssl_err, d->nerr_total);
    for (int i = 0; i < d->nerr; i++) printf("    [%d] lib=%d reason=%d \"%s\"\n", i, ERR_GET_LIB(d->err[i]), ERR_GET_REASON(d->err[i]), d->text[i]);
}

/* ---- observations captured on the server side ---- */
static uint16_t g_sg[32]; static int g_nsg;           /* raw supported_groups seen in the ClientHello callback */
static long g_sh_group = -1;                          /* key_share group id the server wrote in ServerHello */
typedef struct { const char *cb_set; int cb_rc; } cbarg_t; /* optional SSL_set1_groups_list inside the callback (INFO cases only) */

static int hello_cb(SSL *s, int *al, void *arg) {
    cbarg_t *a = arg; const unsigned char *p; size_t n; (void)al;
    g_nsg = 0;
    if (SSL_client_hello_get0_ext(s, TLSEXT_TYPE_supported_groups, &p, &n) && n >= 2) {
        size_t l = ((size_t)p[0] << 8) | p[1];
        if (l + 2 == n && (l % 2) == 0) {
            for (size_t i = 0; i < l && g_nsg < 32; i += 2) g_sg[g_nsg++] = (uint16_t)((p[2 + i] << 8) | p[3 + i]);
        }
    }
    if (a && a->cb_set) a->cb_rc = SSL_set1_groups_list(s, a->cb_set);
    return SSL_CLIENT_HELLO_SUCCESS;
}

/* ---- change 2: bounds-checked ServerHello / HelloRetryRequest key_share group extraction ---- */
/* BEGIN sh_keyshare_group */
/* b/len = one handshake message including its 4-byte header. Returns the key_share group id, or -1 if the message is not a
 * ServerHello/HRR, is malformed, or has no key_share. Every length field is compared with the remaining bytes BEFORE it is
 * used to read or advance; subtractions are only done after the corresponding bound has been established (no unsigned wrap). */
static long sh_keyshare_group(const unsigned char *b, size_t len) {
    size_t pos, end; long g = -1;
    if (b == NULL || len < 44 || b[0] != 2) return -1;      /* min ServerHello: 4+2+32+1+0+2+1+2 = 44 */
    pos = 38;                                                /* handshake header (4) + legacy_version (2) + random (32) */
    {
        size_t sid = b[pos];                                 /* legacy_session_id_echo length; pos < len is guaranteed by len >= 44 */
        pos += 1;
        if (sid > len - pos) return -1;
        pos += sid;
    }
    if (len - pos < 5) return -1;                            /* cipher_suite (2) + compression (1) + extensions length (2) */
    pos += 3;
    end = ((size_t)b[pos] << 8) | b[pos + 1];                /* declared length of the extensions block */
    pos += 2;
    if (end > len - pos) return -1;                          /* declared extensions must fit inside the message */
    end += pos;                                              /* end <= len */
    while (end - pos >= 4) {                                 /* extension header: type (2) + length (2) */
        unsigned t = ((unsigned)b[pos] << 8) | b[pos + 1];
        size_t l = ((size_t)b[pos + 2] << 8) | b[pos + 3];
        pos += 4;
        if (l > end - pos) return -1;                        /* extension body must fit inside the extensions block */
        if (t == (unsigned)TLSEXT_TYPE_key_share) {
            if (l < 2) return -1;                            /* need the 2-byte group id (also the whole body of an HRR key_share) */
            g = (long)(((unsigned)b[pos] << 8) | b[pos + 1]);
        }
        pos += l;
    }
    return g;
}
/* END sh_keyshare_group */
static void msg_cb(int wp, int ver, int ct, const void *buf, size_t len, SSL *s, void *arg) {
    long g; (void)ver; (void)s; (void)arg;
    if (!wp || ct != SSL3_RT_HANDSHAKE || buf == NULL) return;
    g = sh_keyshare_group((const unsigned char *)buf, len);
    if (g >= 0) g_sh_group = g;
}

typedef struct { SSL_CTX *ctx; int lfd; int fin; char neg[64]; diag_t d; } srv_t;
typedef struct { int port; SSL_CTX *ctx; int fin; char neg[64]; diag_t d; } cli_t;
static void set_to(int fd) { struct timeval tv = { 5, 0 }; setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv); setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv); }
static const char *gname(SSL *s) { const char *n = SSL_is_init_finished(s) ? SSL_get0_group_name(s) : NULL; return n ? n : "(none)"; }

static void *srv_thread(void *a) {
    srv_t *S = a; struct timeval tv = { 5, 0 };
    setsockopt(S->lfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    int fd = accept(S->lfd, NULL, NULL); if (fd < 0) return NULL;
    set_to(fd);
    SSL *ssl = SSL_new(S->ctx); SSL_set_fd(ssl, fd);
    ERR_clear_error();                                       /* this thread's queue must be empty before the I/O call */
    int r = SSL_accept(ssl); S->fin = (r == 1);
    if (r != 1) capture(&S->d, ssl, r);
    snprintf(S->neg, sizeof S->neg, "%s", r == 1 ? gname(ssl) : "(none)");
    SSL_free(ssl); close(fd); return NULL;
}
static void run_client(cli_t *C) {
    int fd = socket(AF_INET, SOCK_STREAM, 0), one = 1; struct sockaddr_in a;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one); set_to(fd);
    memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_port = htons(C->port); inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    if (connect(fd, (struct sockaddr *)&a, sizeof a)) { C->fin = 0; snprintf(C->neg, sizeof C->neg, "(connect-failed)"); close(fd); return; }
    SSL *ssl = SSL_new(C->ctx); SSL_set_fd(ssl, fd); SSL_set1_host(ssl, "probe.test");
    ERR_clear_error();
    int r = SSL_connect(ssl); C->fin = (r == 1);
    if (r != 1) capture(&C->d, ssl, r);
    snprintf(C->neg, sizeof C->neg, "%s", r == 1 ? gname(ssl) : "(none)");
    SSL_free(ssl); close(fd);
}

typedef struct {
    int ok, s_fin, c_fin; char s_neg[64], c_neg[64]; long sh; int nsg; uint16_t sg[32]; int cb_rc;
    diag_t sd, cd; fclass_t s_class; int c_tls_failure, c_peer_alert_hf;
} res_t;

/* srv_groups / cli_groups: NULL means "no explicit group call" (OpenSSL built-in default). */
static res_t run_case(const char *cert, const char *key, const char *ca, const char *srv_groups, const char *cli_groups, const char *cb_set) {
    res_t R; memset(&R, 0, sizeof R); g_nsg = 0; g_sh_group = -1;
    SSL_CTX *sctx = mk_ctx(1, cert, key, ca), *cctx = mk_ctx(0, cert, key, ca);
    if (srv_groups && SSL_CTX_set1_groups_list(sctx, srv_groups) != 1) die("server explicit groups rejected");
    if (cli_groups && SSL_CTX_set1_groups_list(cctx, cli_groups) != 1) die("client explicit groups rejected");
    cbarg_t arg = { cb_set, -1 };
    SSL_CTX_set_client_hello_cb(sctx, hello_cb, &arg); SSL_CTX_set_msg_callback(sctx, msg_cb);
    int one = 1, port; srv_t S; cli_t C; memset(&S, 0, sizeof S); memset(&C, 0, sizeof C);
    S.lfd = socket(AF_INET, SOCK_STREAM, 0); setsockopt(S.lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a; memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(S.lfd, (struct sockaddr *)&a, sizeof a) || listen(S.lfd, 4)) die("bind/listen");
    socklen_t l = sizeof a; getsockname(S.lfd, (struct sockaddr *)&a, &l); port = ntohs(a.sin_port);
    S.ctx = sctx; C.port = port; C.ctx = cctx;
    pthread_t th; pthread_create(&th, NULL, srv_thread, &S);
    run_client(&C); pthread_join(th, NULL); close(S.lfd);
    ERR_clear_error();
    R.ok = S.fin && C.fin; R.s_fin = S.fin; R.c_fin = C.fin;
    snprintf(R.s_neg, sizeof R.s_neg, "%s", S.neg); snprintf(R.c_neg, sizeof R.c_neg, "%s", C.neg);
    R.sh = g_sh_group; R.nsg = g_nsg; memcpy(R.sg, g_sg, sizeof R.sg); R.cb_rc = arg.cb_rc;
    R.sd = S.d; R.cd = C.d;
    R.s_class = classify_server(!S.fin, &R.sd);
    R.c_tls_failure = (!C.fin && C.d.valid && C.d.ssl_err == SSL_ERROR_SSL);
    R.c_peer_alert_hf = (!C.fin && C.d.valid && has_reason(&C.d, SSL_R_SSLV3_ALERT_HANDSHAKE_FAILURE));
    SSL_CTX_free(sctx); SSL_CTX_free(cctx);
    return R;
}
static void show(const char *id, const char *sg, const char *cg, const res_t *R) {
    printf("CASE %-3s server=%-15s client=%-15s handshake=%-4s server_neg=%-15s client_neg=%-15s serverhello_group=0x%04lx cb_set_rc=%d client_offered:",
           id, sg ? sg : "DEFAULT", cg ? cg : "DEFAULT", R->ok ? "OK" : "FAIL", R->s_neg, R->c_neg, R->sh < 0 ? 0UL : (unsigned long)R->sh, R->cb_rc);
    for (int i = 0; i < R->nsg; i++) printf(" 0x%04x", R->sg[i]);
    printf("\n");
    show_diag("server", !R->s_fin, &R->sd);
    show_diag("client", !R->c_fin, &R->cd);
    if (!R->ok)
        printf("  CLASSIFY server_failure=%s client_tls_level_failure=%s client_saw_handshake_failure_alert=%s\n",
               fc_name(R->s_class), R->c_tls_failure ? "yes" : "no", R->c_peer_alert_hf ? "yes" : "no");
}
static int is_mlkem768(const res_t *R) { return !strcasecmp(R->s_neg, "MLKEM768") || !strcasecmp(R->c_neg, "MLKEM768"); }
/* AC-2 evidence for a "must not negotiate" case. ALL must hold: neither side completed the handshake; MLKEM768 was not negotiated;
 * the server failure is a TLS-level no-shared-group failure (SSL_R_NO_SUITABLE_KEY_SHARE or SSL_R_NO_SHARED_GROUPS); the client failure
 * is TLS-level (SSL_ERROR_SSL); and the client received the handshake_failure alert (SSL_R_SSLV3_ALERT_HANDSHAKE_FAILURE).
 * Any other kind of failure is NOT evidence. */
static int expected_negotiation_failure(const res_t *R) {
    return !R->s_fin && !R->c_fin && !is_mlkem768(R) && R->s_class == FC_NO_SHARED_GROUP && R->c_tls_failure && R->c_peer_alert_hf;
}
static void explain_ev(const char *id, const res_t *R) {
    printf("AC-2 evidence %s: server_completed=%s client_completed=%s mlkem768_negotiated=%s server_failure=%s client_tls_level_failure=%s client_saw_handshake_failure_alert=%s => %s\n",
           id, R->s_fin ? "YES" : "no", R->c_fin ? "YES" : "no", is_mlkem768(R) ? "YES" : "no", fc_name(R->s_class),
           R->c_tls_failure ? "yes" : "no", R->c_peer_alert_hf ? "yes" : "no",
           expected_negotiation_failure(R) ? "COUNTS as evidence" : "does NOT count (at least one required condition is not met)");
}

int main(int argc, char **argv) {
    if (argc != 4) { fprintf(stderr, "usage: %s leaf.pem leaf.key root.pem\n", argv[0]); return 2; }
    const char *cert = argv[1], *key = argv[2], *ca = argv[3]; Dl_info di; const char *lp = "(unknown)";
    if (dladdr((void *)SSL_new, &di) && di.dli_fname) lp = di.dli_fname;
    printf("PROBE t8_explicit_config (revision r3)\nOPENSSL_VERSION %s\nLIBSSL_PATH %s\n", OpenSSL_version(OPENSSL_VERSION), lp);

    printf("\n--- Matrix (server x client). DEFAULT = no explicit group call; EXPLICIT = SSL_CTX_set1_groups_list(\"MLKEM768\") ---\n");
    res_t m3 = run_case(cert, key, ca, "MLKEM768", "MLKEM768", NULL); show("M3", "MLKEM768", "MLKEM768", &m3);
    long mlkem_id = m3.sh;
    res_t m4 = run_case(cert, key, ca, NULL, NULL, NULL);             show("M4", NULL, NULL, &m4);
    res_t m1 = run_case(cert, key, ca, "MLKEM768", NULL, NULL);       show("M1", "MLKEM768", NULL, &m1);
    res_t m2 = run_case(cert, key, ca, NULL, "MLKEM768", NULL);       show("M2", NULL, "MLKEM768", &m2);
    int default_client_offers = 0; for (int i = 0; i < m4.nsg; i++) if (mlkem_id >= 0 && m4.sg[i] == (uint16_t)mlkem_id) default_client_offers = 1;
    printf("INFO MLKEM768 code point observed in M3 ServerHello = 0x%04lx; default client's supported_groups (M4) contains it: %s\n", mlkem_id < 0 ? 0UL : (unsigned long)mlkem_id, default_client_offers ? "YES" : "NO");

    int ac1 = m4.ok && !is_mlkem768(&m4);
    int m3_ok = m3.ok && !strcasecmp(m3.s_neg, "MLKEM768") && !strcasecmp(m3.c_neg, "MLKEM768");
    int ac2 = m3_ok && expected_negotiation_failure(&m1) && expected_negotiation_failure(&m2);

    printf("\n--- Spelling: strings given to SSL_set1_groups_list (per-connection API used by the adapter) and SSL_CTX_set1_groups_list ---\n");
    const char *spell[] = { "MLKEM768", "MLKEM76", "MLKEM786", "MLKEM768X", "X25519MLKEM76", "X25519:MLKEM786" };
    int ac3 = 1; SSL_CTX *tc = mk_ctx(1, cert, key, ca);
    for (size_t i = 0; i < sizeof spell / sizeof spell[0]; i++) {
        int want = (i == 0) ? 1 : 0; SSL *s = SSL_new(tc); ERR_clear_error();
        int rs = SSL_set1_groups_list(s, spell[i]); int es = ERR_peek_error() != 0; ERR_clear_error();
        SSL_CTX *c2 = mk_ctx(1, cert, key, ca); int rc = SSL_CTX_set1_groups_list(c2, spell[i]); int ec = ERR_peek_error() != 0; ERR_clear_error();
        int ok = (rs == want) && (rc == want); if (!ok) ac3 = 0;
        printf("SPELL %-18s %-8s SSL_set1_groups_list rc=%d (error queued: %s)  SSL_CTX_set1_groups_list rc=%d (error queued: %s)  expected rc=%d => %s\n",
               spell[i], i == 0 ? "(control)" : "(typo)", rs, es ? "yes" : "no", rc, ec ? "yes" : "no", want, ok ? "OK" : "UNEXPECTED");
        SSL_free(s); SSL_CTX_free(c2);
    }
    SSL_CTX_free(tc);

    printf("\n--- INFO only (does not affect the verdict) ---\n");
    printf("INFO-1 failed per-connection call inside the callback, rc deliberately ignored; server ctx default = wide list X25519:X25519MLKEM768:MLKEM768\n");
    res_t i1 = run_case(cert, key, ca, "X25519:X25519MLKEM768:MLKEM768", "*X25519MLKEM768:*MLKEM768:*X25519", "MLKEM76"); show("I1", "wide+badcb", "all3", &i1);
    printf("INFO-2 same, but the callback uses the forbidden '?' prefix (\"?MLKEM76\")\n");
    res_t i2 = run_case(cert, key, ca, "X25519:X25519MLKEM768:MLKEM768", "*X25519MLKEM768:*MLKEM768:*X25519", "?MLKEM76"); show("I2", "wide+?cb", "all3", &i2);

    printf("\n");
    explain_ev("M1", &m1);
    explain_ev("M2", &m2);
    printf("AC-1 default group list does not select MLKEM768 (M4 completes and negotiates something else): %s\n", ac1 ? "PASS" : "FAIL");
    printf("AC-2 MLKEM768 only when configured on both sides (M3 succeeds; M1 and M2 fail as no-shared-group failures with the client receiving the handshake_failure alert): %s\n", ac2 ? "PASS" : "FAIL");
    printf("AC-3 misspelled names return 0 at SSL and SSL_CTX level, control returns 1: %s\n", ac3 ? "PASS" : "FAIL");
    printf("T8_RESULT=%s\n", (ac1 && ac2 && ac3) ? "PASS" : "FAIL");
    return (ac1 && ac2 && ac3) ? 0 : 1;
}
