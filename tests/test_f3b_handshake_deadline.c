#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>

#include <openssl/err.h>
#include <openssl/ssl.h>

#include "tls_adapter.h"

#define DEADLINE_MS 200

static unsigned int observer_calls;
static int observer_valid;
static unsigned char observed_digest[32];

static void observe(const struct pqc_tls_connection_state *state)
{
    unsigned int len = 0;
    observer_calls++;
    if (!state->first_decision_sealed || !state->first_decision_json ||
        state->callback_count != 1)
        return;
    if (EVP_Digest(state->first_decision_json,
                   strlen(state->first_decision_json), observed_digest,
                   &len, EVP_sha256(), NULL) != 1 || len != 32)
        return;
    observer_valid = memcmp(observed_digest, state->first_decision_sha256, 32) == 0;
}

static long elapsed_ms(struct timespec start, struct timespec end)
{
    return (end.tv_sec - start.tv_sec) * 1000L +
           (end.tv_nsec - start.tv_nsec) / 1000000L;
}

static int remaining_ms(struct timespec start)
{
    struct timespec now;
    long elapsed_ns;

    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return -1;

    elapsed_ns = (now.tv_sec - start.tv_sec) * 1000000000L +
                 (now.tv_nsec - start.tv_nsec);

    elapsed_ns = (long)DEADLINE_MS * 1000000L - elapsed_ns;

    if (elapsed_ns <= 0)
        return 0;

    return (int)((elapsed_ns + 999999L) / 1000000L);
}

int main(void)
{
    SSL_CTX *server_ctx = NULL;
    SSL_CTX *client_ctx = NULL;
    SSL *server_ssl = NULL;
    SSL *client_ssl = NULL;

    struct pqc_tls_adapter_config config = {
        .policy = PQC_P0,
        .migration = PQC_M0,
        .mode = PQC_B1A,
        .loss_probability = 0.0,
        .n_segments = NULL,
        .decision_observer = observe
    };

    const struct pqc_tls_connection_state *state = NULL;
    struct timespec start, end;
    struct pollfd pfd;
    int sockets[2] = { -1, -1 };
    int flags;
    int client_ret;
    int server_ret;
    int ssl_error;
    int poll_ret;
    int timed_out = 0;
    int handshake_complete = 0;
    int trial_accepted = 0;
    int handshake_finished = 0;
    int group_verified = 0;
    int passed = 0;
    long duration = -1;

    printf("F3B_HANDSHAKE_DEADLINE_START\n");
    printf("OPENSSL=%s\n", OpenSSL_version(OPENSSL_VERSION));
    printf("DEADLINE_BUDGET_MS=%d\n", DEADLINE_MS);

    if (!pqc_tls_adapter_init()) {
        printf("F3B_RESULT=FAIL_ADAPTER_INIT\n");
        goto cleanup;
    }

    server_ctx = SSL_CTX_new(TLS_server_method());
    client_ctx = SSL_CTX_new(TLS_client_method());

    if (server_ctx == NULL || client_ctx == NULL)
        goto cleanup;

    if (SSL_CTX_set_min_proto_version(server_ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(server_ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_min_proto_version(client_ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(client_ctx, TLS1_3_VERSION) != 1)
        goto cleanup;

    if (SSL_CTX_set_ciphersuites(
            server_ctx, "TLS_AES_128_GCM_SHA256") != 1 ||
        SSL_CTX_set_ciphersuites(
            client_ctx, "TLS_AES_128_GCM_SHA256") != 1)
        goto cleanup;

    if (SSL_CTX_use_certificate_file(
            server_ctx, "probes/certs/leaf.pem",
            SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_use_PrivateKey_file(
            server_ctx, "probes/certs/leaf.key",
            SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(server_ctx) != 1)
        goto cleanup;

    if (SSL_CTX_set1_groups_list(client_ctx, "X25519") != 1)
        goto cleanup;

    SSL_CTX_set_session_cache_mode(server_ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_session_cache_mode(client_ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_options(server_ctx, SSL_OP_NO_TICKET);

    if (SSL_CTX_set_num_tickets(server_ctx, 0) != 1)
        goto cleanup;

    if (SSL_CTX_set1_groups_list(
            server_ctx, "X25519MLKEM768") != 1)
        goto cleanup;

    if (!pqc_tls_adapter_install(server_ctx, &config))
        goto cleanup;

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) != 0)
        goto cleanup;

    flags = fcntl(sockets[0], F_GETFL, 0);
    if (flags < 0 || fcntl(sockets[0], F_SETFL, flags | O_NONBLOCK) < 0)
        goto cleanup;

    flags = fcntl(sockets[1], F_GETFL, 0);
    if (flags < 0 || fcntl(sockets[1], F_SETFL, flags | O_NONBLOCK) < 0)
        goto cleanup;

    server_ssl = SSL_new(server_ctx);
    client_ssl = SSL_new(client_ctx);

    if (server_ssl == NULL || client_ssl == NULL)
        goto cleanup;

    if (SSL_set_fd(server_ssl, sockets[0]) != 1 ||
        SSL_set_fd(client_ssl, sockets[1]) != 1)
        goto cleanup;

    SSL_set_accept_state(server_ssl);
    SSL_set_connect_state(client_ssl);

    if (clock_gettime(CLOCK_MONOTONIC, &start) != 0)
        goto cleanup;

    /*
     * Client sends its initial ClientHello and then stops.
     * It deliberately does not read the server flight or send Finished.
     */
    client_ret = SSL_do_handshake(client_ssl);

    if (client_ret == 1) {
        printf("CLIENT_UNEXPECTEDLY_COMPLETED=1\n");
        goto cleanup;
    }

    ssl_error = SSL_get_error(client_ssl, client_ret);
    printf("CLIENT_INITIAL_SSL_ERROR=%d\n", ssl_error);

    if (ssl_error != SSL_ERROR_WANT_READ)
        goto cleanup;

    /*
     * Server processes ClientHello, runs the real adapter callback,
     * and should stop waiting for the client's next handshake message.
     */
    server_ret = SSL_accept(server_ssl);

    if (server_ret == 1) {
        printf("SERVER_UNEXPECTEDLY_COMPLETED=1\n");
        goto cleanup;
    }

    ssl_error = SSL_get_error(server_ssl, server_ret);
    printf("SERVER_INITIAL_SSL_ERROR=%d\n", ssl_error);

    if (ssl_error != SSL_ERROR_WANT_READ &&
        ssl_error != SSL_ERROR_WANT_WRITE)
        goto cleanup;

    if (observer_calls != 1 || !observer_valid ||
        SSL_is_init_finished(server_ssl))
        goto cleanup;
    printf("OBSERVER_BEFORE_COMPLETION=PASS\n");

    pfd.fd = sockets[0];
    pfd.events = (ssl_error == SSL_ERROR_WANT_READ) ? POLLIN : POLLOUT;
    pfd.revents = 0;

    while (!handshake_complete) {
        int timeout = remaining_ms(start);

        if (timeout < 0)
            goto cleanup;

        if (timeout == 0) {
            timed_out = 1;
            break;
        }

        pfd.revents = 0;
        poll_ret = poll(&pfd, 1, timeout);

        if (poll_ret == 0) {
            timed_out = 1;
            break;
        }

        if (poll_ret < 0) {
            if (errno == EINTR)
                continue;
            goto cleanup;
        }

        if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))
            break;

        server_ret = SSL_accept(server_ssl);

        if (server_ret == 1) {
            handshake_complete = 1;
            break;
        }

        ssl_error = SSL_get_error(server_ssl, server_ret);

        if (ssl_error == SSL_ERROR_WANT_READ)
            pfd.events = POLLIN;
        else if (ssl_error == SSL_ERROR_WANT_WRITE)
            pfd.events = POLLOUT;
        else
            break;
    }

    if (clock_gettime(CLOCK_MONOTONIC, &end) != 0)
        goto cleanup;

    duration = elapsed_ms(start, end);
    state = pqc_tls_adapter_get_state(server_ssl);

    printf("ELAPSED_MS=%ld\n", duration);
    printf("TIMEOUT_OCCURRED=%d\n", timed_out);
    printf("SERVER_HANDSHAKE_COMPLETE=%d\n", handshake_complete);

    if (state == NULL)
        goto cleanup;

    printf("CALLBACK_COUNT=%d\n", state->callback_count);
    printf("SELECTED_CONFIG=%s\n",
           pqc_config_name((enum pqc_config)state->selected_config));

    handshake_finished = SSL_is_init_finished(server_ssl);
    group_verified =
        pqc_tls_adapter_verify_negotiated(server_ssl, NULL);

    trial_accepted =
        (!timed_out && handshake_complete &&
         handshake_finished && group_verified);

    printf("SSL_IS_INIT_FINISHED=%d\n", handshake_finished);
    printf("GROUP_VERIFIER_RESULT=%d\n", group_verified);
    printf("TRIAL_ACCEPTED=%d\n", trial_accepted);
    printf("DEADLINE_GATE_REJECTED=%d\n", !trial_accepted);

    printf("OBSERVER_CALLS=%u\n", observer_calls);
    if (observer_calls != 1 || !observer_valid ||
        memcmp(observed_digest, state->first_decision_sha256, 32) != 0)
        goto cleanup;
    printf("OBSERVER_SEAL_INTEGRITY=PASS\n");

    if (timed_out &&
        !handshake_complete &&
        !handshake_finished &&
        state->callback_count == 1 &&
        state->selected_config == PQC_C1 &&
        duration >= DEADLINE_MS - 10 &&
        duration < DEADLINE_MS + 1000 &&
        !trial_accepted) {
        passed = 1;
    }


cleanup:
    printf("F3B_RESULT=%s\n", passed ? "PASS" : "FAIL");

    SSL_free(server_ssl);
    SSL_free(client_ssl);
    SSL_CTX_free(server_ctx);
    SSL_CTX_free(client_ctx);

    if (sockets[0] >= 0)
        close(sockets[0]);
    if (sockets[1] >= 0)
        close(sockets[1]);

    return passed ? 0 : 1;
}
