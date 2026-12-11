#define _POSIX_C_SOURCE 200809L

#include "tls_adapter.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/ssl.h>

#define T9_PORT 44341

static const char *group_names[3] = {
    "X25519", "X25519MLKEM768", "MLKEM768"
};

struct client_task {
    SSL_CTX *ctx;
    char groups[128];
    int port;
    int result;
    char negotiated_name[64];
    char converted_name[64];
    long negotiated_nid;
    long verify_result;
};

static void *client_worker(void *arg)
{
    struct client_task *task = arg;
    struct sockaddr_in address;
    SSL *ssl = NULL;
    int fd = -1;

    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons((unsigned short)task->port);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        goto done;

    if (connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0)
        goto done;

    ssl = SSL_new(task->ctx);
    if (ssl == NULL)
        goto done;

    if (SSL_set_fd(ssl, fd) != 1 ||
        SSL_set1_groups_list(ssl, task->groups) != 1 ||
        SSL_set1_host(ssl, "probe.test") != 1)
        goto done;

    if (SSL_connect(ssl) != 1)
        goto done;

    {
        const char *name = SSL_get0_group_name(ssl);
        long nid = SSL_get_negotiated_group(ssl);
        const char *converted =
            (nid > 0) ? SSL_group_to_name(ssl, (int)nid) : NULL;

        if (name == NULL || converted == NULL)
            goto done;

        snprintf(task->negotiated_name, sizeof(task->negotiated_name),
                 "%s", name);
        snprintf(task->converted_name, sizeof(task->converted_name),
                 "%s", converted);
        task->negotiated_nid = nid;
        task->verify_result = SSL_get_verify_result(ssl);
        task->result = 1;
    }

done:
    SSL_free(ssl);
    if (fd >= 0)
        close(fd);
    return NULL;
}

static void make_groups(int target, int force_hrr, char *out, size_t size)
{
    int order[3];
    int first;
    int second;
    int third;

    if (!force_hrr) {
        first = target;
        second = (target + 1) % 3;
        third = (target + 2) % 3;
    } else {
        first = (target + 1) % 3;
        second = target;
        third = (target + 2) % 3;
    }

    order[0] = first;
    order[1] = second;
    order[2] = third;

    snprintf(out, size, "%s:%s:%s",
             group_names[order[0]],
             group_names[order[1]],
             group_names[order[2]]);
}

static int run_case(int target, int force_hrr, int case_number)
{
    SSL_CTX *server_ctx = NULL;
    SSL_CTX *client_ctx = NULL;
    SSL *server_ssl = NULL;
    struct pqc_tls_adapter_config config;
    const struct pqc_tls_connection_state *state = NULL;
    struct client_task client;
    pthread_t thread;
    int thread_started = 0;
    int listener = -1;
    int accepted = -1;
    int reuse = 1;
    int server_result = -1;
    int ok = 0;
    struct sockaddr_in address;
    socklen_t address_len = sizeof(address);
    char client_groups[128];
    const char *server_name = NULL;
    const char *server_converted = NULL;
    long server_nid = 0;
    int expected_callbacks = force_hrr ? 2 : 1;
    int context_group = (target + 1) % 3;

    memset(&client, 0, sizeof(client));
    client.result = -1;
    client.port = T9_PORT;
    make_groups(target, force_hrr, client_groups, sizeof(client_groups));
    snprintf(client.groups, sizeof(client.groups), "%s", client_groups);

    memset(&config, 0, sizeof(config));
    config.policy = (enum pqc_policy)0;       /* P0 */
    config.migration = (enum pqc_migration)0; /* M0 */
    config.mode = (enum pqc_mode)target;      /* B1a/B1b/B1c */
    config.loss_probability = 0.0;
    config.n_segments = NULL;

    fprintf(stdout,
            "T9_CASE_START case=%d target=C%d expected_group=%s "
            "forced_hrr=%d client_groups=%s context_group=%s\n",
            case_number, target + 1, group_names[target],
            force_hrr, client_groups, group_names[context_group]);
    fflush(stdout);

    server_ctx = SSL_CTX_new(TLS_server_method());
    client_ctx = SSL_CTX_new(TLS_client_method());
    if (server_ctx == NULL || client_ctx == NULL)
        goto cleanup;

    if (SSL_CTX_set_min_proto_version(server_ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(server_ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_min_proto_version(client_ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(client_ctx, TLS1_3_VERSION) != 1)
        goto cleanup;

    if (SSL_CTX_set_ciphersuites(server_ctx, "TLS_AES_128_GCM_SHA256") != 1 ||
        SSL_CTX_set_ciphersuites(client_ctx, "TLS_AES_128_GCM_SHA256") != 1)
        goto cleanup;

    if (SSL_CTX_use_certificate_file(
            server_ctx, "probes/certs/leaf.pem", SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_use_PrivateKey_file(
            server_ctx, "probes/certs/leaf.key", SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(server_ctx) != 1 ||
        SSL_CTX_load_verify_locations(
            client_ctx, "probes/certs/root.pem", NULL) != 1)
        goto cleanup;

    SSL_CTX_set_verify(client_ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_session_cache_mode(server_ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_session_cache_mode(client_ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_options(server_ctx, SSL_OP_NO_TICKET);
    if (SSL_CTX_set_num_tickets(server_ctx, 0) != 1)
        goto cleanup;

    if (SSL_CTX_set1_groups_list(
            server_ctx, group_names[context_group]) != 1 ||
        !pqc_tls_adapter_install(server_ctx, &config))
        goto cleanup;

    listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0 ||
        setsockopt(listener, SOL_SOCKET, SO_REUSEADDR,
                   &reuse, sizeof(reuse)) != 0)
        goto cleanup;

    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons(T9_PORT);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    if (bind(listener, (struct sockaddr *)&address, sizeof(address)) != 0 ||
        listen(listener, 1) != 0)
        goto cleanup;

    client.ctx = client_ctx;
    if (pthread_create(&thread, NULL, client_worker, &client) != 0)
        goto cleanup;
    thread_started = 1;

    accepted = accept(listener, (struct sockaddr *)&address, &address_len);
    if (accepted < 0)
        goto cleanup;

    server_ssl = SSL_new(server_ctx);
    if (server_ssl == NULL || SSL_set_fd(server_ssl, accepted) != 1)
        goto cleanup;

    SSL_set_accept_state(server_ssl);
    server_result = SSL_accept(server_ssl);

    pthread_join(thread, NULL);
    thread_started = 0;

    state = pqc_tls_adapter_get_state(server_ssl);

    if (server_result == 1 && client.result == 1 &&
        state != NULL && !state->failed &&
        state->selected_config == target &&
        state->callback_count == expected_callbacks &&
        state->second_client_hello_seen == force_hrr &&
        pqc_tls_adapter_verify_negotiated(server_ssl, &server_nid)) {

        server_name = SSL_get0_group_name(server_ssl);
        server_nid = SSL_get_negotiated_group(server_ssl);
        server_converted = (server_nid > 0)
            ? SSL_group_to_name(server_ssl, (int)server_nid) : NULL;

        if (server_name != NULL && server_converted != NULL &&
            strcasecmp(server_name, group_names[target]) == 0 &&
            strcasecmp(server_converted, group_names[target]) == 0 &&
            strcasecmp(client.negotiated_name, group_names[target]) == 0 &&
            strcasecmp(client.converted_name, group_names[target]) == 0 &&
            client.verify_result == X509_V_OK) {
            ok = 1;
        }
    }

    fprintf(stdout,
            "T9_CASE_RESULT case=%d status=%s server_handshake=%d "
            "client_handshake=%d selected=%d callbacks=%d "
            "second_client_hello=%d server_group=%s server_nid=%ld "
            "server_converted=%s client_group=%s client_nid=%ld "
            "client_converted=%s client_verify=%ld\n",
            case_number, ok ? "PASS" : "FAIL",
            server_result, client.result,
            state ? state->selected_config : -99,
            state ? state->callback_count : -1,
            state ? state->second_client_hello_seen : -1,
            server_name ? server_name : "NULL",
            server_nid,
            server_converted ? server_converted : "NULL",
            client.negotiated_name[0] ? client.negotiated_name : "NULL",
            client.negotiated_nid,
            client.converted_name[0] ? client.converted_name : "NULL",
            client.verify_result);
    fflush(stdout);

cleanup:
    if (thread_started)
        pthread_join(thread, NULL);
    SSL_free(server_ssl);
    if (accepted >= 0)
        close(accepted);
    if (listener >= 0)
        close(listener);
    SSL_CTX_free(server_ctx);
    SSL_CTX_free(client_ctx);

    if (!ok)
        ERR_print_errors_fp(stderr);

    return ok;
}

int main(void)
{
    int target;
    int case_number = 0;
    int passed = 0;
    int failed = 0;

    printf("T9_TCP_PROBE_START\n");
    printf("OPENSSL=%s\n", OpenSSL_version(OPENSSL_VERSION));
    printf("TRANSPORT=TCP_LOOPBACK\n");
    printf("CASES=3_NORMAL_PLUS_3_FORCED_HRR\n");

    if (!pqc_tls_adapter_init()) {
        printf("T9_INIT=FAIL\n");
        return 1;
    }

    for (target = 0; target < 3; ++target) {
        case_number++;
        if (run_case(target, 0, case_number))
            passed++;
        else
            failed++;
    }

    for (target = 0; target < 3; ++target) {
        case_number++;
        if (run_case(target, 1, case_number))
            passed++;
        else
            failed++;
    }

    printf("T9_TOTAL=%d\n", passed + failed);
    printf("T9_PASSED=%d\n", passed);
    printf("T9_FAILED=%d\n", failed);
    printf("T9_TCP_PROBE_RESULT=%s\n",
           passed == 6 && failed == 0 ? "PASS" : "FAIL");

    return (passed == 6 && failed == 0) ? 0 : 1;
}
