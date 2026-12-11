#define _POSIX_C_SOURCE 200809L

#include "tls_adapter.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/ssl.h>

#define T10_PORT 44342
#define T10_SERVER_IP "10.200.1.2"
#define T10_CLIENT_IP "10.200.1.1"
#define T10_ALL_CLIENT_SHARES "*X25519:*X25519MLKEM768:*MLKEM768"

static const char *group_names[3] = {
    "X25519", "X25519MLKEM768", "MLKEM768"
};

static FILE *keylog_file;

static void keylog_callback(const SSL *ssl, const char *line)
{
    (void)ssl;
    if (keylog_file != NULL) {
        (void)fprintf(keylog_file, "%s\n", line);
        (void)fflush(keylog_file);
    }
}

static int set_tcp_nodelay(int fd)
{
    int one = 1;
    return setsockopt(fd, IPPROTO_TCP, TCP_NODELAY,
                      &one, sizeof(one)) == 0;
}

static int configure_tls13(SSL_CTX *ctx, int is_server)
{
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_ciphersuites(ctx, "TLS_AES_128_GCM_SHA256") != 1)
        return 0;

    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);

    if (is_server && SSL_CTX_set_num_tickets(ctx, 0) != 1)
        return 0;

    return 1;
}

static int parse_target(const char *s)
{
    char *end = NULL;
    long v = strtol(s, &end, 10);
    if (end == s || *end != '\0' || v < 1 || v > 3)
        return -1;
    return (int)v - 1;
}

static int parse_count(const char *s)
{
    char *end = NULL;
    long v = strtol(s, &end, 10);
    if (end == s || *end != '\0' || v < 1 || v > 10000)
        return -1;
    return (int)v;
}

static int run_server(int target, int count)
{
    SSL_CTX *ctx = NULL;
    struct pqc_tls_adapter_config adapter_config;
    int listener = -1, accepted = -1, one = 1;
    struct sockaddr_in addr;
    int completed = 0, failed = 0;

    memset(&adapter_config, 0, sizeof(adapter_config));
    adapter_config.policy = (enum pqc_policy)0;       /* P0 */
    adapter_config.migration = (enum pqc_migration)0; /* M0 */
    adapter_config.mode = (enum pqc_mode)target;      /* B1a/B1b/B1c */
    adapter_config.loss_probability = 0.0;
    adapter_config.n_segments = NULL;

    if (!pqc_tls_adapter_init()) {
        fprintf(stderr, "SERVER_ERROR=adapter_init\n");
        return 2;
    }

    ctx = SSL_CTX_new(TLS_server_method());
    if (ctx == NULL || !configure_tls13(ctx, 1))
        goto fatal;

    if (SSL_CTX_use_certificate_file(
            ctx, "probes/certs/leaf.pem", SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_use_PrivateKey_file(
            ctx, "probes/certs/leaf.key", SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1)
        goto fatal;

    /*
     * Deliberately set a context-level group different from some targets.
     * The production per-connection callback must override it.
     */
    if (SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768") != 1 ||
        !pqc_tls_adapter_install(ctx, &adapter_config))
        goto fatal;

    listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0 ||
        setsockopt(listener, SOL_SOCKET, SO_REUSEADDR,
                   &one, sizeof(one)) != 0)
        goto fatal;

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(T10_PORT);
    if (inet_pton(AF_INET, T10_SERVER_IP, &addr.sin_addr) != 1)
        goto fatal;

    if (bind(listener, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(listener, 32) != 0)
        goto fatal;

    printf("T10_SERVER_READY target=C%d group=%s expected_connections=%d "
           "bind=%s:%d\n",
           target + 1, group_names[target], count, T10_SERVER_IP, T10_PORT);
    fflush(stdout);

    while (completed + failed < count) {
        SSL *ssl = NULL;
        const struct pqc_tls_connection_state *state;
        long nid = 0;
        const char *group = NULL;
        int handshake_result = -1;
        int ok = 0;

        accepted = accept(listener, NULL, NULL);
        if (accepted < 0) {
            perror("accept");
            failed++;
            continue;
        }

        if (!set_tcp_nodelay(accepted)) {
            perror("server TCP_NODELAY");
            close(accepted);
            accepted = -1;
            failed++;
            continue;
        }

        ssl = SSL_new(ctx);
        if (ssl != NULL && SSL_set_fd(ssl, accepted) == 1) {
            SSL_set_accept_state(ssl);
            handshake_result = SSL_accept(ssl);
        }

        state = (ssl != NULL) ? pqc_tls_adapter_get_state(ssl) : NULL;
        if (handshake_result == 1 && state != NULL &&
            !state->failed && state->selected_config == target &&
            state->callback_count == 1 &&
            state->second_client_hello_seen == 0 &&
            pqc_tls_adapter_verify_negotiated(ssl, &nid)) {
            group = SSL_get0_group_name(ssl);
            if (group != NULL &&
                strcasecmp(group, group_names[target]) == 0)
                ok = 1;
        }

        printf("T10_SERVER_CONNECTION index=%d status=%s ssl_accept=%d "
               "selected=%d callbacks=%d hrr=%d group=%s nid=%ld\n",
               completed + failed + 1, ok ? "PASS" : "FAIL",
               handshake_result,
               state ? state->selected_config : -1,
               state ? state->callback_count : -1,
               state ? state->second_client_hello_seen : -1,
               group ? group : "NULL", nid);
        fflush(stdout);

        if (ssl != NULL)
            SSL_free(ssl);
        close(accepted);
        accepted = -1;

        if (ok)
            completed++;
        else
            failed++;
    }

    printf("T10_SERVER_COMPLETED=%d\nT10_SERVER_FAILED=%d\n"
           "T10_SERVER_RESULT=%s\n",
           completed, failed, failed == 0 ? "PASS" : "FAIL");
    fflush(stdout);

    close(listener);
    SSL_CTX_free(ctx);
    return failed == 0 ? 0 : 1;

fatal:
    fprintf(stderr, "T10_SERVER_FATAL\n");
    ERR_print_errors_fp(stderr);
    if (accepted >= 0) close(accepted);
    if (listener >= 0) close(listener);
    SSL_CTX_free(ctx);
    return 2;
}

static int run_client(int target, int count, const char *keylog_path)
{
    SSL_CTX *ctx = NULL;
    int completed = 0, failed = 0;

    keylog_file = fopen(keylog_path, "a");
    if (keylog_file == NULL) {
        perror("open keylog");
        return 2;
    }
    (void)fchmod(fileno(keylog_file), 0600);

    ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == NULL || !configure_tls13(ctx, 0))
        goto fatal;

    if (SSL_CTX_load_verify_locations(
            ctx, "probes/certs/root.pem", NULL) != 1)
        goto fatal;

    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_keylog_callback(ctx, keylog_callback);

    printf("T10_CLIENT_START target=C%d expected_group=%s count=%d "
           "client_groups=%s\n",
           target + 1, group_names[target], count, T10_ALL_CLIENT_SHARES);
    fflush(stdout);

    for (int i = 0; i < count; i++) {
        SSL *ssl = NULL;
        int fd = -1, ok = 0;
        struct sockaddr_in addr;
        const char *group = NULL;
        long verify_result = -1;

        fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0 || !set_tcp_nodelay(fd))
            goto client_case_done;

        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_port = htons(T10_PORT);
        if (inet_pton(AF_INET, T10_SERVER_IP, &addr.sin_addr) != 1 ||
            connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0)
            goto client_case_done;

        ssl = SSL_new(ctx);
        if (ssl == NULL || SSL_set_fd(ssl, fd) != 1 ||
            SSL_set1_groups_list(ssl, T10_ALL_CLIENT_SHARES) != 1 ||
            SSL_set1_host(ssl, "probe.test") != 1 ||
            SSL_set_tlsext_host_name(ssl, "probe.test") != 1)
            goto client_case_done;

        if (SSL_connect(ssl) != 1)
            goto client_case_done;

        group = SSL_get0_group_name(ssl);
        verify_result = SSL_get_verify_result(ssl);
        if (group != NULL &&
            strcasecmp(group, group_names[target]) == 0 &&
            verify_result == X509_V_OK)
            ok = 1;

client_case_done:
        printf("T10_CLIENT_CONNECTION index=%d status=%s group=%s "
               "verify_result=%ld\n",
               i + 1, ok ? "PASS" : "FAIL",
               group ? group : "NULL", verify_result);
        fflush(stdout);

        if (ssl != NULL)
            SSL_free(ssl);
        if (fd >= 0)
            close(fd);

        if (ok)
            completed++;
        else
            failed++;

        if (!ok)
            ERR_print_errors_fp(stderr);
    }

    printf("T10_CLIENT_COMPLETED=%d\nT10_CLIENT_FAILED=%d\n"
           "T10_CLIENT_RESULT=%s\n",
           completed, failed, failed == 0 ? "PASS" : "FAIL");
    fflush(stdout);

    SSL_CTX_free(ctx);
    fclose(keylog_file);
    keylog_file = NULL;
    return failed == 0 ? 0 : 1;

fatal:
    fprintf(stderr, "T10_CLIENT_FATAL\n");
    ERR_print_errors_fp(stderr);
    SSL_CTX_free(ctx);
    fclose(keylog_file);
    keylog_file = NULL;
    return 2;
}

int main(int argc, char **argv)
{
    int target, count;
    (void)umask(077);

    if (argc < 4) {
        fprintf(stderr,
            "Usage:\n"
            "  %s server <target-1|2|3> <count>\n"
            "  %s client <target-1|2|3> <count> <keylog-file>\n",
            argv[0], argv[0]);
        return 2;
    }

    target = parse_target(argv[2]);
    count = parse_count(argv[3]);
    if (target < 0 || count < 1) {
        fprintf(stderr, "Invalid target or count\n");
        return 2;
    }

    if (strcmp(argv[1], "server") == 0)
        return run_server(target, count);

    if (strcmp(argv[1], "client") == 0 && argc == 5)
        return run_client(target, count, argv[4]);

    fprintf(stderr, "Invalid mode or arguments\n");
    return 2;
}
