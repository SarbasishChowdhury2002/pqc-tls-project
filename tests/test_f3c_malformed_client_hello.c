#define _POSIX_C_SOURCE 200809L

#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/ssl.h>

#include "tls_adapter.h"

#define TLS_RECORD_HEADER 5
#define TLS_RECORD_MAX 18432
#define TLS_HANDSHAKE 22
#define HS_CLIENT_HELLO 1
#define GROUP_X25519 0x001d
#define GROUP_MLKEM768 0x0201
#define EXT_SUPPORTED_GROUPS 10

struct client_task {
    SSL *ssl;
    int result;
};

struct relay_state {
    int fd[2];                 /* 0 = client side, 1 = server side */
    unsigned int client_hellos;
    unsigned int mutated_client_hellos;
    unsigned int removed_groups;
    unsigned int relay_errors;
};

static uint16_t get_u16(const unsigned char *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t get_u24(const unsigned char *p)
{
    return ((uint32_t)p[0] << 16) |
           ((uint32_t)p[1] << 8) |
           (uint32_t)p[2];
}

static void put_u16(unsigned char *p, uint16_t v)
{
    p[0] = (unsigned char)(v >> 8);
    p[1] = (unsigned char)v;
}


static int read_exact(int fd, unsigned char *buf, size_t len)
{
    size_t done = 0;

    while (done < len) {
        ssize_t n = recv(fd, buf + done, len - done, 0);

        if (n == 0)
            return done == 0 ? 0 : -1;

        if (n < 0)
            return -1;

        done += (size_t)n;
    }

    return 1;
}

static int send_exact(int fd, const unsigned char *buf, size_t len)
{
    size_t done = 0;

    while (done < len) {
        ssize_t n = send(fd, buf + done, len - done, 0);

        if (n <= 0)
            return -1;

        done += (size_t)n;
    }

    return 1;
}

/*
 * Remove MLKEM768 from the supported_groups extension of one complete
 * ClientHello TLS record. The key_share extension is deliberately untouched.
 *
 * All enclosing lengths are updated. The function rejects unexpected
 * layouts rather than forwarding a partially modified message.
 */
/*
 * Corrupt only the inner supported_groups vector length in one ClientHello.
 * The extension length and all enclosing TLS lengths remain unchanged.
 */
static int malform_supported_groups_length(
    unsigned char *record,
    size_t record_len)
{
    unsigned char *hs;
    unsigned char *body;
    size_t payload_len;
    size_t body_len;
    size_t p;
    size_t extensions_start;
    size_t extensions_end;
    size_t ext_pos;
    unsigned int found = 0;

    if (record_len < TLS_RECORD_HEADER + 4 ||
        record[0] != TLS_HANDSHAKE)
        return -1;

    payload_len = record_len - TLS_RECORD_HEADER;
    hs = record + TLS_RECORD_HEADER;

    if (hs[0] != HS_CLIENT_HELLO ||
        get_u24(hs + 1) != payload_len - 4)
        return -1;

    body = hs + 4;
    body_len = payload_len - 4;
    p = 34; /* legacy_version + random */

    /* legacy_session_id */
    if (p >= body_len)
        return -1;
    {
        size_t n = body[p++];
        if (n > body_len - p)
            return -1;
        p += n;
    }

    /* cipher_suites */
    if (p + 2 > body_len)
        return -1;
    {
        size_t n = get_u16(body + p);
        p += 2;
        if (n > body_len - p)
            return -1;
        p += n;
    }

    /* legacy_compression_methods */
    if (p >= body_len)
        return -1;
    {
        size_t n = body[p++];
        if (n > body_len - p)
            return -1;
        p += n;
    }

    if (p + 2 > body_len)
        return -1;

    if (get_u16(body + p) != body_len - (p + 2))
        return -1;

    extensions_start = p + 2;
    extensions_end = body_len;
    ext_pos = extensions_start;

    while (ext_pos < extensions_end) {
        uint16_t ext_type;
        size_t ext_len;
        size_t ext_data;

        if (extensions_end - ext_pos < 4)
            return -1;

        ext_type = get_u16(body + ext_pos);
        ext_len = get_u16(body + ext_pos + 2);
        ext_data = ext_pos + 4;

        if (ext_len > extensions_end - ext_data)
            return -1;

        if (ext_type == EXT_SUPPORTED_GROUPS) {
            size_t vector_len;

            found++;
            if (found != 1 || ext_len < 4)
                return -1;

            vector_len = get_u16(body + ext_data);

            if (vector_len == 0 ||
                (vector_len & 1u) != 0 ||
                vector_len != ext_len - 2 ||
                vector_len > 0xfffd)
                return -1;

            /* Deliberately claim two bytes more than the vector contains. */
            put_u16(body + ext_data, (uint16_t)(vector_len + 2));
        }

        ext_pos += 4 + ext_len;
    }

    if (found != 1)
        return -1;

    /* TLS record, handshake and extension lengths remain unchanged. */
    return (int)record_len;
}

/* Forward one TLS record, optionally corrupting the first client-to-server ClientHello. */
static int relay_one_record(struct relay_state *s, int direction)
{
    unsigned char record[TLS_RECORD_MAX];
    size_t record_len;
    uint16_t payload_len;
    int source = s->fd[direction];
    int destination = s->fd[1 - direction];

    int rc = read_exact(source, record, TLS_RECORD_HEADER);

    if (rc <= 0)
        return rc;

    payload_len = get_u16(record + 3);

    if ((size_t)payload_len + TLS_RECORD_HEADER > sizeof(record))
        return -1;

    rc = read_exact(source, record + TLS_RECORD_HEADER, payload_len);

    if (rc != 1)
        return -1;

    record_len = TLS_RECORD_HEADER + payload_len;

    if (direction == 0 &&
        record[0] == TLS_HANDSHAKE &&
        payload_len >= 4 &&
        record[TLS_RECORD_HEADER] == HS_CLIENT_HELLO) {

        s->client_hellos++;

        if (s->client_hellos == 1) {
            fprintf(stderr,
                    "RELAY_CH record_len=%zu record_type=%u "
                    "record_version=%02x%02x payload_len=%u "
                    "handshake_type=%u handshake_len=%u\n",
                    record_len, record[0], record[1], record[2],
                    payload_len, record[TLS_RECORD_HEADER],
                    get_u24(record + TLS_RECORD_HEADER + 1));
            fflush(stderr);

            int new_len = malform_supported_groups_length(
                record, record_len);

            if (new_len < 0) {
                fprintf(stderr, "CH1_MALFORMATION_REJECTED_UNEXPECTED_LAYOUT\n");
                return -1;
            }

            record_len = (size_t)new_len;
            s->mutated_client_hellos++;
            printf("RELAY_CH1_MALFORMED=1\n");
            fflush(stdout);
        }
    }

    if (send_exact(destination, record, record_len) != 1)
        return -1;

    return 1;
}

static void *relay_worker(void *arg)
{
    struct relay_state *s = arg;
    struct pollfd fds[2];

    fds[0].fd = s->fd[0];
    fds[0].events = POLLIN;
    fds[1].fd = s->fd[1];
    fds[1].events = POLLIN;

    while (fds[0].fd >= 0 || fds[1].fd >= 0) {
        int pr = poll(fds, 2, 10000);

        if (pr < 0) {
            s->relay_errors++;
            break;
        }

        if (pr == 0) {
            s->relay_errors++;
            fprintf(stderr, "RELAY_TIMEOUT\n");
            break;
        }

        for (int i = 0; i < 2; ++i) {
            if (fds[i].fd < 0)
                continue;

            if (fds[i].revents & (POLLIN | POLLHUP | POLLERR)) {
                int rc = relay_one_record(s, i);

                if (rc == 0) {
                    shutdown(fds[1 - i].fd, SHUT_WR);
                    fds[i].fd = -1;
                } else if (rc < 0) {
                    s->relay_errors++;
                    shutdown(fds[1 - i].fd, SHUT_RDWR);
                    fds[i].fd = -1;
                }
            }
        }
    }

    return NULL;
}

static void *client_worker(void *arg)
{
    struct client_task *task = arg;
    task->result = SSL_connect(task->ssl);
    return NULL;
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
        .mode = PQC_B1C,
        .loss_probability = 0.0,
        .n_segments = NULL
    };

    struct pqc_tls_connection_state const *state = NULL;
    struct client_task task = { NULL, -1 };
    struct relay_state relay;
    pthread_t relay_thread;
    pthread_t client_thread;

    int client_pair[2] = { -1, -1 };
    int server_pair[2] = { -1, -1 };
    int relay_started = 0;
    int client_started = 0;
    int server_result = -1;
    int success = 0;

    memset(&relay, 0, sizeof(relay));
    relay.fd[0] = -1;
    relay.fd[1] = -1;

    (void)signal(SIGPIPE, SIG_IGN);
    printf("F3C_MALFORMED_CLIENT_HELLO_START\n");
    printf("OPENSSL=%s\n", OpenSSL_version(OPENSSL_VERSION));

    if (!pqc_tls_adapter_init())
        goto cleanup;

    server_ctx = SSL_CTX_new(TLS_server_method());
    client_ctx = SSL_CTX_new(TLS_client_method());

    if (server_ctx == NULL || client_ctx == NULL)
        goto cleanup;

    if (SSL_CTX_set_min_proto_version(server_ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(server_ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_min_proto_version(client_ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(client_ctx, TLS1_3_VERSION) != 1)
        goto cleanup;

    if (SSL_CTX_set_ciphersuites(server_ctx,
            "TLS_AES_128_GCM_SHA256") != 1 ||
        SSL_CTX_set_ciphersuites(client_ctx,
            "TLS_AES_128_GCM_SHA256") != 1)
        goto cleanup;

    if (SSL_CTX_use_certificate_file(server_ctx,
            "probes/certs/leaf.pem", SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_use_PrivateKey_file(server_ctx,
            "probes/certs/leaf.key", SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(server_ctx) != 1)
        goto cleanup;

    if (SSL_CTX_load_verify_locations(client_ctx,
            "probes/certs/root.pem", NULL) != 1)
        goto cleanup;

    SSL_CTX_set_verify(client_ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_session_cache_mode(server_ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_session_cache_mode(client_ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_options(server_ctx, SSL_OP_NO_TICKET);

    if (SSL_CTX_set_num_tickets(server_ctx, 0) != 1)
        goto cleanup;

    if (SSL_CTX_set1_groups_list(server_ctx, "X25519MLKEM768") != 1)
        goto cleanup;

    if (!pqc_tls_adapter_install(server_ctx, &config))
        goto cleanup;

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, client_pair) != 0 ||
        socketpair(AF_UNIX, SOCK_STREAM, 0, server_pair) != 0)
        goto cleanup;

    relay.fd[0] = client_pair[1];
    relay.fd[1] = server_pair[1];

    client_ssl = SSL_new(client_ctx);
    server_ssl = SSL_new(server_ctx);

    if (client_ssl == NULL || server_ssl == NULL)
        goto cleanup;

    if (SSL_set_fd(client_ssl, client_pair[0]) != 1 ||
        SSL_set_fd(server_ssl, server_pair[0]) != 1)
        goto cleanup;

    /*
     * The client supports both groups, but its initial key share is
     * expected to be X25519. The server's static C3 selection forces HRR.
     */
    if (SSL_set1_groups_list(client_ssl, "X25519:MLKEM768") != 1 ||
        SSL_set1_host(client_ssl, "probe.test") != 1)
        goto cleanup;

    SSL_set_connect_state(client_ssl);
    SSL_set_accept_state(server_ssl);

    if (pthread_create(&relay_thread, NULL, relay_worker, &relay) != 0)
        goto cleanup;
    relay_started = 1;

    task.ssl = client_ssl;

    if (pthread_create(&client_thread, NULL, client_worker, &task) != 0)
        goto cleanup;
    client_started = 1;

    server_result = SSL_accept(server_ssl);

    pthread_join(client_thread, NULL);
    client_started = 0;

    state = pqc_tls_adapter_get_state(server_ssl);

    printf("SERVER_RESULT=%d CLIENT_RESULT=%d\n",
           server_result, task.result);

    if (state != NULL) {
        printf("CALLBACK_COUNT=%d\n", state->callback_count);
        printf("SELECTED_CONFIG=%d\n", state->selected_config);
        printf("FAILED=%d FAILURE_ALERT=%d\n",
               state->failed, state->failure_alert);
        printf("SUPPORTED_FIRST=0x%02x SUPPORTED_SECOND=0x%02x\n",
               state->supported_first, state->supported_second);
        printf("SECOND_CLIENT_HELLO=%d\n",
               state->second_client_hello_seen);
    }

    /*
     * Adapter-parser path: callback runs, parser rejects malformed
     * supported_groups, and no configuration is selected.
     */
    if (state != NULL &&
        server_result != 1 &&
        task.result != 1 &&
        state->callback_count == 1 &&
        state->failed &&
        state->failure_alert == SSL_AD_DECODE_ERROR &&
        state->selected_config == -1 &&
        !state->second_client_hello_seen &&
        relay.client_hellos == 1 &&
        relay.mutated_client_hellos == 1 &&
        relay.relay_errors == 0) {
    if (!state->first_decision_sealed || state->first_decision_json == NULL)
        goto cleanup;
    printf("RA1_F3C ");
    for (unsigned int j = 0; j < 32; ++j)
        printf("%02x", (unsigned)state->first_decision_sha256[j]);
    printf(" %s\n", state->first_decision_json);
        success = 1;
    }

    if (state == NULL || state->callback_count == 0) {
        printf("F3C_CLASSIFICATION=OPENSSL_PRE_CALLBACK_REJECTION\n");
    } else if (!success) {
        printf("F3C_CLASSIFICATION=UNEXPECTED_REJECTION_PATH\n");
    } else {
        printf("F3C_CLASSIFICATION=ADAPTER_PARSER_REJECTION\n");
    }

cleanup:
    if (client_started)
        pthread_join(client_thread, NULL);

    if (client_pair[0] >= 0)
        shutdown(client_pair[0], SHUT_RDWR);
    if (server_pair[0] >= 0)
        shutdown(server_pair[0], SHUT_RDWR);

    if (relay_started)
        pthread_join(relay_thread, NULL);

    printf("RELAY_CLIENT_HELLOS=%u\n", relay.client_hellos);
    printf("RELAY_MUTATIONS=%u\n", relay.mutated_client_hellos);
    printf("RELAY_ERRORS=%u\n", relay.relay_errors);
    printf("F3C_RESULT=%s\n", success ? "PASS" : "FAIL");

    if (!success)
        ERR_print_errors_fp(stderr);

    SSL_free(client_ssl);
    SSL_free(server_ssl);
    SSL_CTX_free(client_ctx);
    SSL_CTX_free(server_ctx);

    if (client_pair[0] >= 0)
        close(client_pair[0]);
    if (client_pair[1] >= 0)
        close(client_pair[1]);
    if (server_pair[0] >= 0)
        close(server_pair[0]);
    if (server_pair[1] >= 0)
        close(server_pair[1]);

    return success ? 0 : 1;
}
