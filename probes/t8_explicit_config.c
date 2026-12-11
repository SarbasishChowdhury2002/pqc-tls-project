/* T-8 (spec §26): explicit-configuration behavior for MLKEM768. PROBE CODE, not production code.
 *  AC-1  the default group list does not select MLKEM768
 *  AC-2  MLKEM768 negotiates only when configured on BOTH sides
 *  AC-3  a misspelled group name errors (SSL_set1_groups_list / SSL_CTX_set1_groups_list return 0) rather than silently widening
 * INFO observations (never affect the verdict): behavior after a failed call; behavior of the '?' prefix (forbidden by spec P9).
 * Self-contained: loopback TCP, in-process server thread + client. TLS 1.3 only, fixed ECDSA P-256 auth, tickets off. */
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
static void msg_cb(int wp, int ver, int ct, const void *buf, size_t len, SSL *s, void *arg) {
    const unsigned char *b = buf; (void)ver; (void)s; (void)arg;
    if (!wp || ct != SSL3_RT_HANDSHAKE || len < 44 || b[0] != 2) return;
    size_t pos = 38 + 1 + b[38] + 3;
    if (pos + 2 > len) return;
    size_t end = pos + 2 + (((size_t)b[pos] << 8) | b[pos + 1]); pos += 2;
    while (end <= len && pos + 4 <= end) {
        unsigned t = (b[pos] << 8) | b[pos + 1]; size_t l = ((size_t)b[pos + 2] << 8) | b[pos + 3]; pos += 4;
        if (t == (unsigned)TLSEXT_TYPE_key_share && l >= 2) g_sh_group = (b[pos] << 8) | b[pos + 1];
        pos += l;
    }
}

typedef struct { SSL_CTX *ctx; int lfd; int fin; char neg[64]; } srv_t;
typedef struct { int port; SSL_CTX *ctx; int fin; char neg[64]; } cli_t;
static void set_to(int fd) { struct timeval tv = { 5, 0 }; setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv); setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv); }
static const char *gname(SSL *s) { const char *n = SSL_is_init_finished(s) ? SSL_get0_group_name(s) : NULL; return n ? n : "(none)"; }

static void *srv_thread(void *a) {
    srv_t *S = a; struct timeval tv = { 5, 0 };
    setsockopt(S->lfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    int fd = accept(S->lfd, NULL, NULL); if (fd < 0) return NULL;
    set_to(fd);
    SSL *ssl = SSL_new(S->ctx); SSL_set_fd(ssl, fd);
    int r = SSL_accept(ssl); S->fin = (r == 1);
    snprintf(S->neg, sizeof S->neg, "%s", r == 1 ? gname(ssl) : "(none)");
    SSL_free(ssl); close(fd); return NULL;
}
static void run_client(cli_t *C) {
    int fd = socket(AF_INET, SOCK_STREAM, 0), one = 1; struct sockaddr_in a;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one); set_to(fd);
    memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_port = htons(C->port); inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    if (connect(fd, (struct sockaddr *)&a, sizeof a)) { C->fin = 0; snprintf(C->neg, sizeof C->neg, "(connect-failed)"); close(fd); return; }
    SSL *ssl = SSL_new(C->ctx); SSL_set_fd(ssl, fd); SSL_set1_host(ssl, "probe.test");
    int r = SSL_connect(ssl); C->fin = (r == 1);
    snprintf(C->neg, sizeof C->neg, "%s", r == 1 ? gname(ssl) : "(none)");
    SSL_free(ssl); close(fd);
}

typedef struct { int ok; char s_neg[64], c_neg[64]; long sh; int nsg; uint16_t sg[32]; int cb_rc; } res_t;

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
    R.ok = S.fin && C.fin; snprintf(R.s_neg, sizeof R.s_neg, "%s", S.neg); snprintf(R.c_neg, sizeof R.c_neg, "%s", C.neg);
    R.sh = g_sh_group; R.nsg = g_nsg; memcpy(R.sg, g_sg, sizeof R.sg); R.cb_rc = arg.cb_rc;
    SSL_CTX_free(sctx); SSL_CTX_free(cctx);
    return R;
}
static void show(const char *id, const char *sg, const char *cg, const res_t *R) {
    printf("CASE %-3s server=%-15s client=%-15s handshake=%-4s server_neg=%-15s client_neg=%-15s serverhello_group=0x%04lx cb_set_rc=%d client_offered:",
           id, sg ? sg : "DEFAULT", cg ? cg : "DEFAULT", R->ok ? "OK" : "FAIL", R->s_neg, R->c_neg, R->sh < 0 ? 0UL : (unsigned long)R->sh, R->cb_rc);
    for (int i = 0; i < R->nsg; i++) printf(" 0x%04x", R->sg[i]);
    printf("\n");
}
static int is_mlkem768(const res_t *R) { return !strcasecmp(R->s_neg, "MLKEM768") || !strcasecmp(R->c_neg, "MLKEM768"); }

int main(int argc, char **argv) {
    if (argc != 4) { fprintf(stderr, "usage: %s leaf.pem leaf.key root.pem\n", argv[0]); return 2; }
    const char *cert = argv[1], *key = argv[2], *ca = argv[3]; Dl_info di; const char *lp = "(unknown)";
    if (dladdr((void *)SSL_new, &di) && di.dli_fname) lp = di.dli_fname;
    printf("PROBE t8_explicit_config\nOPENSSL_VERSION %s\nLIBSSL_PATH %s\n", OpenSSL_version(OPENSSL_VERSION), lp);

    printf("\n--- Matrix (server x client). DEFAULT = no explicit group call; EXPLICIT = SSL_CTX_set1_groups_list(\"MLKEM768\") ---\n");
    res_t m3 = run_case(cert, key, ca, "MLKEM768", "MLKEM768", NULL); show("M3", "MLKEM768", "MLKEM768", &m3);
    long mlkem_id = m3.sh;
    res_t m4 = run_case(cert, key, ca, NULL, NULL, NULL);             show("M4", NULL, NULL, &m4);
    res_t m1 = run_case(cert, key, ca, "MLKEM768", NULL, NULL);       show("M1", "MLKEM768", NULL, &m1);
    res_t m2 = run_case(cert, key, ca, NULL, "MLKEM768", NULL);       show("M2", NULL, "MLKEM768", &m2);
    int default_client_offers = 0; for (int i = 0; i < m4.nsg; i++) if (mlkem_id >= 0 && m4.sg[i] == (uint16_t)mlkem_id) default_client_offers = 1;
    printf("INFO MLKEM768 code point observed in M3 ServerHello = 0x%04lx; default client's supported_groups (M4) contains it: %s\n", mlkem_id < 0 ? 0UL : (unsigned long)mlkem_id, default_client_offers ? "YES" : "NO");

    int ac1 = m4.ok && !is_mlkem768(&m4);
    int ac2 = (m3.ok && !strcasecmp(m3.s_neg, "MLKEM768") && !strcasecmp(m3.c_neg, "MLKEM768")) && !m1.ok && !is_mlkem768(&m1) && !m2.ok && !is_mlkem768(&m2);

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

    printf("\nAC-1 default group list does not select MLKEM768 (M4 completes and negotiates something else): %s\n", ac1 ? "PASS" : "FAIL");
    printf("AC-2 MLKEM768 only when configured on both sides (M3 succeeds; M1 and M2 do not): %s\n", ac2 ? "PASS" : "FAIL");
    printf("AC-3 misspelled names return 0 at SSL and SSL_CTX level, control returns 1: %s\n", ac3 ? "PASS" : "FAIL");
    printf("T8_RESULT=%s\n", (ac1 && ac2 && ac3) ? "PASS" : "FAIL");
    return (ac1 && ac2 && ac3) ? 0 : 1;
}
