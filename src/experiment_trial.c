#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "tls_adapter.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <linux/tcp.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/stat.h>

#include <openssl/err.h>
#include <openssl/ssl.h>

static const char *groups[3] = {"X25519", "X25519MLKEM768", "MLKEM768"};
static const char *all_shares = "*X25519:*X25519MLKEM768:*MLKEM768";

static uint64_t ns_now(clockid_t id)
{
    struct timespec ts;
    if (clock_gettime(id, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static int parse_int(const char *s, int min, int max, int *out)
{
    char *end = NULL;
    long v;
    if (!s || !*s) return 0;
    v = strtol(s, &end, 10);
    if (*end || v < min || v > max) return 0;
    *out = (int)v;
    return 1;
}

static int parse_double(const char *s, double *out)
{
    char *end = NULL;
    double v;
    if (!s || !*s) return 0;
    v = strtod(s, &end);
    if (*end || !(v >= 0.0 && v < 1.0)) return 0;
    *out = v;
    return 1;
}

static int set_nodelay(int fd)
{
    int one = 1;
    return setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) == 0;
}

static int tls13_context(SSL_CTX *ctx, int server)
{
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_ciphersuites(ctx, "TLS_AES_128_GCM_SHA256") != 1)
        return 0;
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
    if (server && SSL_CTX_set_num_tickets(ctx, 0) != 1) return 0;
    return 1;
}

static void tcp_metrics(int fd, int *valid, unsigned int *in, unsigned int *out)
{
    struct tcp_info info;
    socklen_t len = (socklen_t)sizeof(info);
    memset(&info, 0, sizeof(info));
    *valid = 0;
    *in = 0;
    *out = 0;
    if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &len) == 0 &&
        len >= offsetof(struct tcp_info, tcpi_segs_out) + sizeof(info.tcpi_segs_out)) {
        *valid = 1;
        *in = info.tcpi_segs_in;
        *out = info.tcpi_segs_out;
    }
}

static void emit_seal_fields(const struct pqc_tls_connection_state *state)
{
    if (state && state->first_decision_sealed && state->first_decision_json) {
        const unsigned char *p = (const unsigned char *)state->first_decision_json;
        printf(",\"first_decision_json\":\"");
        for (; *p; ++p) {
            if (*p == '"' || *p == '\\') putchar('\\');
            if (*p < 32) printf("\\u%04x", (unsigned)*p);
            else putchar(*p);
        }
        printf("\",\"first_decision_sha256\":\"");
        for (unsigned i = 0; i < 32; ++i)
            printf("%02x", (unsigned)state->first_decision_sha256[i]);
        putchar('"');
    }
}

static void emit_first_decision(const struct pqc_tls_connection_state *state)
{
    printf("{\"role\":\"server\",\"record_type\":\"first_decision\"");
    emit_seal_fields(state);
    puts("}");
    fflush(stdout);
}

static void emit_result(
    const char *role, int ok, int ssl_result, long verify_result,
    const char *group, int selected, int callbacks, int hrr, int group_verified,
    uint64_t duration_ns, uint64_t cpu_ns, uint64_t bio_read, uint64_t bio_written,
    int tcp_valid, unsigned int segs_in, unsigned int segs_out,
    const struct pqc_tls_connection_state *state)
{
    printf("{\"role\":\"%s\",\"status\":\"%s\",\"ssl_result\":%d,"
           "\"verify_result\":%ld,\"group\":\"%s\",\"selected_config\":%d,"
           "\"callback_count\":%d,\"hrr\":%d,\"group_verified\":%d,"
           "\"handshake_duration_ns\":%llu,\"cpu_duration_ns\":%llu,"
           "\"bio_read_bytes\":%llu,\"bio_written_bytes\":%llu,"
           "\"tcp_info_valid\":%s,\"tcp_segs_in\":%u,\"tcp_segs_out\":%u",
           role, ok ? "PASS" : "FAIL", ssl_result, verify_result,
           group ? group : "", selected, callbacks, hrr, group_verified,
           (unsigned long long)duration_ns, (unsigned long long)cpu_ns,
           (unsigned long long)bio_read, (unsigned long long)bio_written,
           tcp_valid ? "true" : "false", segs_in, segs_out);
    if (state && state->config_snapshot_valid) {
        printf(",\"decision\":{\"policy\":%d,\"migration\":%d,\"mode\":%d,"
               "\"loss_probability\":%.17g,\"n_segments\":[%u,%u,%u],"
               "\"supported\":%u,\"immediate\":%u,\"valid\":%u,"
               "\"ranked\":[",
               (int)state->config_snapshot.policy,
               (int)state->config_snapshot.migration,
               (int)state->config_snapshot.mode,
               state->config_snapshot.loss_probability,
               state->n_segments_snapshot[0], state->n_segments_snapshot[1],
               state->n_segments_snapshot[2], (unsigned)state->supported_first,
               (unsigned)state->immediate_first, (unsigned)state->valid_first);
        for (unsigned i = 0; i < state->ranked_count && i < 3; ++i)
            printf("%s%d", i ? "," : "", state->ranked_candidates[i]);
        printf("],\"alternative_count\":%u,\"failed\":%d,\"failure_alert\":%d}",
               state->alternative_count, state->failed, state->failure_alert);
    }
    emit_seal_fields(state);
    puts("}");
    fflush(stdout);
}

static int run_server(int argc, char **argv)
{
    int port, policy, migration, mode, fd = -1, listener = -1, one = 1;
    double loss;
    unsigned int n[3];
    int n1, n2, n3;
    struct sockaddr_in addr;
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    struct pqc_tls_adapter_config ac;
    const struct pqc_tls_connection_state *state = NULL;
    const char *group = NULL;
    long nid = 0;
    int ssl_result = -1, ok = 0, group_ok = 0, tcp_valid = 0;
    unsigned int segs_in = 0, segs_out = 0;
    uint64_t t0 = 0, t1 = 0, c0 = 0, c1 = 0, br = 0, bw = 0;

    if (argc != 13 ||
        !parse_int(argv[2], 1, 65535, &port) ||
        !parse_int(argv[6], 0, 2, &policy) ||
        !parse_int(argv[7], 0, 2, &migration) ||
        !parse_int(argv[8], 0, 4, &mode) ||
        !parse_double(argv[9], &loss) ||
        !parse_int(argv[10], 1, 1000, &n1) ||
        !parse_int(argv[11], 1, 1000, &n2) ||
        !parse_int(argv[12], 1, 1000, &n3)) {
        fprintf(stderr, "server arguments invalid\n");
        return 2;
    }

    n[0] = (unsigned int)n1; n[1] = (unsigned int)n2; n[2] = (unsigned int)n3;
    memset(&ac, 0, sizeof(ac));
    ac.policy = (enum pqc_policy)policy;
    ac.migration = (enum pqc_migration)migration;
    ac.mode = (enum pqc_mode)mode;
    ac.loss_probability = loss;
    ac.n_segments = n;
    ac.decision_observer = emit_first_decision;

    if (!pqc_tls_adapter_init()) return 2;
    ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx || !tls13_context(ctx, 1) ||
        SSL_CTX_use_certificate_file(ctx, argv[4], SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, argv[5], SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1 ||
        SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768") != 1 ||
        !pqc_tls_adapter_install(ctx, &ac))
        goto fatal;

    listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0 || setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0)
        goto fatal;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, argv[3], &addr.sin_addr) != 1 ||
        bind(listener, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(listener, 1) != 0)
        goto fatal;

    puts("READY");
    fflush(stdout);
    fd = accept(listener, NULL, NULL);
    if (fd < 0 || !set_nodelay(fd)) goto finish;
    ssl = SSL_new(ctx);
    if (!ssl || SSL_set_fd(ssl, fd) != 1) goto finish;
    SSL_set_accept_state(ssl);
    c0 = ns_now(CLOCK_THREAD_CPUTIME_ID);
    t0 = ns_now(CLOCK_MONOTONIC);
    ssl_result = SSL_accept(ssl);
    t1 = ns_now(CLOCK_MONOTONIC);
    c1 = ns_now(CLOCK_THREAD_CPUTIME_ID);

    state = pqc_tls_adapter_get_state(ssl);
    if (ssl_result == 1 && state && !state->failed &&
        pqc_tls_adapter_verify_negotiated(ssl, &nid)) {
        group = SSL_get0_group_name(ssl);
        group_ok = group != NULL &&
            strcasecmp(group, groups[state->selected_config]) == 0;
        ok = group_ok;
    }
    if (ssl) {
        BIO *rb = SSL_get_rbio(ssl), *wb = SSL_get_wbio(ssl);
        if (rb) br = BIO_number_read(rb);
        if (wb) bw = BIO_number_written(wb);
    }
    if (fd >= 0) tcp_metrics(fd, &tcp_valid, &segs_in, &segs_out);
finish:
    emit_result("server", ok, ssl_result, -1, group,
        state ? state->selected_config : -1,
        state ? state->callback_count : 0,
        state ? state->second_client_hello_seen : 0, group_ok,
        t1 >= t0 ? t1 - t0 : 0, c1 >= c0 ? c1 - c0 : 0,
        br, bw, tcp_valid, segs_in, segs_out, state);
    if (ssl) SSL_free(ssl);
    if (fd >= 0) close(fd);
    if (listener >= 0) close(listener);
    SSL_CTX_free(ctx);
    return ok ? 0 : 1;
fatal:
    ERR_print_errors_fp(stderr);
    if (ssl) SSL_free(ssl);
    if (fd >= 0) close(fd);
    if (listener >= 0) close(listener);
    SSL_CTX_free(ctx);
    return 2;
}

static int run_client(int argc, char **argv)
{
    int port, fd = -1, tcp_valid = 0, ssl_result = -1, ok = 0;
    unsigned int segs_in = 0, segs_out = 0;
    struct sockaddr_in addr;
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    const char *group = NULL;
    long verify_result = -1;
    uint64_t t0 = 0, t1 = 0, c0 = 0, c1 = 0, br = 0, bw = 0;
    int group_ok = 0;

    if (argc != 6 || !parse_int(argv[2], 1, 65535, &port)) {
        fprintf(stderr, "client arguments invalid\n");
        return 2;
    }
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0 || !set_nodelay(fd)) goto finish;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, argv[3], &addr.sin_addr) != 1 ||
        connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0)
        goto finish;

    ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx || !tls13_context(ctx, 0) ||
        SSL_CTX_load_verify_locations(ctx, argv[4], NULL) != 1)
        goto finish;
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    ssl = SSL_new(ctx);
    if (!ssl || SSL_set_fd(ssl, fd) != 1 ||
        SSL_set1_groups_list(ssl, all_shares) != 1 ||
        SSL_set1_host(ssl, argv[5]) != 1 ||
        SSL_set_tlsext_host_name(ssl, argv[5]) != 1)
        goto finish;

    c0 = ns_now(CLOCK_THREAD_CPUTIME_ID);
    t0 = ns_now(CLOCK_MONOTONIC);
    ssl_result = SSL_connect(ssl);
    t1 = ns_now(CLOCK_MONOTONIC);
    c1 = ns_now(CLOCK_THREAD_CPUTIME_ID);
    verify_result = SSL_get_verify_result(ssl);
    group = SSL_get0_group_name(ssl);
    group_ok = ssl_result == 1 && verify_result == X509_V_OK && group != NULL;
    ok = group_ok;
    {
        BIO *rb = SSL_get_rbio(ssl), *wb = SSL_get_wbio(ssl);
        if (rb) br = BIO_number_read(rb);
        if (wb) bw = BIO_number_written(wb);
    }
    tcp_metrics(fd, &tcp_valid, &segs_in, &segs_out);
finish:
    emit_result("client", ok, ssl_result, verify_result, group,
        -1, 0, 0, group_ok,
        t1 >= t0 ? t1 - t0 : 0, c1 >= c0 ? c1 - c0 : 0,
        br, bw, tcp_valid, segs_in, segs_out, NULL);
    if (ssl) SSL_free(ssl);
    if (ctx) SSL_CTX_free(ctx);
    if (fd >= 0) close(fd);
    return ok ? 0 : 1;
}

int main(int argc, char **argv)
{
    (void)umask(077);
    if (argc < 2) {
        fprintf(stderr, "usage: experiment_trial server|client ...\n");
        return 2;
    }
    if (strcmp(argv[1], "server") == 0) return run_server(argc, argv);
    if (strcmp(argv[1], "client") == 0) return run_client(argc, argv);
    fprintf(stderr, "unknown role\n");
    return 2;
}
