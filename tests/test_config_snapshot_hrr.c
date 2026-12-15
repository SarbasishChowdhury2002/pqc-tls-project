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
#include <openssl/evp.h>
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
    SSL_CTX *update_ctx;
    struct pqc_tls_adapter_config updated_config;
    int update_result;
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

static void put_u24(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)(v >> 16);
    p[1] = (unsigned char)(v >> 8);
    p[2] = (unsigned char)v;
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
static int remove_mlkem768_from_client_hello(
    unsigned char *record,
    size_t record_len)
{
    unsigned char *hs;
    unsigned char *body;
    size_t payload_len;
    size_t p;
    size_t extensions_len_pos;
    size_t extensions_start;
    size_t extensions_end;
    size_t ext_pos;
    unsigned int found_extension = 0;
    unsigned int found_group = 0;

    if (record_len < TLS_RECORD_HEADER + 4 ||
        record[0] != TLS_HANDSHAKE)
        do { fprintf(stderr, "MUTATION_PARSE_FAIL line=%d\n", __LINE__); return -1; } while (0);

    payload_len = record_len - TLS_RECORD_HEADER;
    hs = record + TLS_RECORD_HEADER;

    if (hs[0] != HS_CLIENT_HELLO ||
        get_u24(hs + 1) != payload_len - 4)
        do { fprintf(stderr, "MUTATION_PARSE_FAIL line=%d\n", __LINE__); return -1; } while (0);

    body = hs + 4;
    p = 0;

    /* legacy_version + random */
    if (payload_len < 4 + 34)
        do { fprintf(stderr, "MUTATION_PARSE_FAIL line=%d\n", __LINE__); return -1; } while (0);
    p += 34;

    /* legacy_session_id */
    if (p >= payload_len - 4)
        do { fprintf(stderr, "MUTATION_PARSE_FAIL line=%d\n", __LINE__); return -1; } while (0);
    {
        size_t n = body[p++];
        if (n > payload_len - 4 - p)
            do { fprintf(stderr, "MUTATION_PARSE_FAIL line=%d\n", __LINE__); return -1; } while (0);
        p += n;
    }

    /* cipher_suites */
    if (p + 2 > payload_len - 4)
        do { fprintf(stderr, "MUTATION_PARSE_FAIL line=%d\n", __LINE__); return -1; } while (0);
    {
        size_t n = get_u16(body + p);
        p += 2;
        if (n > payload_len - 4 - p)
            do { fprintf(stderr, "MUTATION_PARSE_FAIL line=%d\n", __LINE__); return -1; } while (0);
        p += n;
    }

    /* legacy_compression_methods */
    if (p >= payload_len - 4)
        do { fprintf(stderr, "MUTATION_PARSE_FAIL line=%d\n", __LINE__); return -1; } while (0);
    {
        size_t n = body[p++];
        if (n > payload_len - 4 - p)
            do { fprintf(stderr, "MUTATION_PARSE_FAIL line=%d\n", __LINE__); return -1; } while (0);
        p += n;
    }

    if (p + 2 > payload_len - 4)
        do { fprintf(stderr, "MUTATION_PARSE_FAIL line=%d\n", __LINE__); return -1; } while (0);

    extensions_len_pos = p;
    extensions_start = p + 2;

    if (get_u16(body + extensions_len_pos) !=
        payload_len - 4 - extensions_start)
        do { fprintf(stderr, "MUTATION_PARSE_FAIL line=%d\n", __LINE__); return -1; } while (0);

    extensions_end = payload_len - 4;
    ext_pos = extensions_start;

    while (ext_pos < extensions_end) {
        uint16_t ext_type;
        size_t ext_len;
        size_t ext_data;
        size_t list_len;
        size_t group_pos;
        size_t group_end;

        if (extensions_end - ext_pos < 4)
            do { fprintf(stderr, "MUTATION_PARSE_FAIL line=%d\n", __LINE__); return -1; } while (0);

        ext_type = get_u16(body + ext_pos);
        ext_len = get_u16(body + ext_pos + 2);
        ext_data = ext_pos + 4;
if (ext_data > extensions_end ||
            ext_len > extensions_end - ext_data)
            do { fprintf(stderr, "MUTATION_PARSE_FAIL line=%d\n", __LINE__); return -1; } while (0);

        if (ext_type == EXT_SUPPORTED_GROUPS) {
            found_extension++;

            if (found_extension != 1 || ext_len < 4)
                do { fprintf(stderr, "MUTATION_PARSE_FAIL line=%d\n", __LINE__); return -1; } while (0);

            list_len = get_u16(body + ext_data);

            if (list_len != ext_len - 2 || (list_len & 1u) != 0)
                do { fprintf(stderr, "MUTATION_PARSE_FAIL line=%d\n", __LINE__); return -1; } while (0);

            group_pos = ext_data + 2;
            group_end = group_pos + list_len;

            while (group_pos < group_end) {
                uint16_t group = get_u16(body + group_pos);

                if (group == GROUP_MLKEM768) {
                    if (found_group != 0)
                        do { fprintf(stderr, "MUTATION_PARSE_FAIL line=%d\n", __LINE__); return -1; } while (0);

                    /*
                     * Remove the two-byte NamedGroup and shift the
                     * entire remaining extension block, including
                     * subsequent extensions, left by two bytes.
                     */
                    memmove(body + group_pos,
                            body + group_pos + 2,
                            extensions_end - (group_pos + 2));

                    found_group = 1;
                    group_end -= 2;
                    list_len -= 2;
                    ext_len -= 2;
                    extensions_end -= 2;
                    payload_len -= 2;
                    record_len -= 2;

                    put_u16(body + ext_data, (uint16_t)list_len);
                    put_u16(body + ext_pos + 2, (uint16_t)ext_len);
                    put_u16(body + extensions_len_pos,
                            (uint16_t)(extensions_end -
                                       extensions_start));
                    put_u24(hs + 1, (uint32_t)(payload_len - 4));
                    put_u16(record + 3,
                            (uint16_t)(record_len -
                                       TLS_RECORD_HEADER));

                    if (group_end - group_pos < 2)
                        break;
                } else {
                    group_pos += 2;
                }
            }
        }

        ext_pos += 4 + ext_len;
    }

    if (found_extension != 1 || found_group != 1)
        do { fprintf(stderr, "MUTATION_PARSE_FAIL line=%d\n", __LINE__); return -1; } while (0);

    /* Confirm X25519 remains advertised. */
    {
        size_t q = extensions_start;

        while (q < extensions_end) {
            uint16_t type = get_u16(body + q);
            size_t len = get_u16(body + q + 2);

            if (type == EXT_SUPPORTED_GROUPS) {
                size_t r = q + 6;
                size_t end = q + 4 + len;
                int x25519_found = 0;

                while (r + 2 <= end) {
                    if (get_u16(body + r) == GROUP_X25519)
                        x25519_found = 1;
                    r += 2;
                }

                if (!x25519_found)
                    do { fprintf(stderr, "MUTATION_PARSE_FAIL line=%d\n", __LINE__); return -1; } while (0);
            }

            q += 4 + len;
        }
    }

    return (int)record_len;
}

/* Forward exactly one TLS record, optionally modifying client-to-server CH2. */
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

        if (s->client_hellos == 2) {
            if (s->update_ctx != NULL) {
                s->update_result = pqc_tls_adapter_update_config(
                    s->update_ctx, &s->updated_config);
                printf("CONTEXT_CONFIG_UPDATE=%d NEW_MODE=%d\n",
                       s->update_result, s->updated_config.mode);
                fflush(stdout);
            }

            fprintf(stderr,
                    "RELAY_CH record_len=%zu record_type=%u "
                    "record_version=%02x%02x payload_len=%u "
                    "handshake_type=%u handshake_len=%u\n",
                    record_len, record[0], record[1], record[2],
                    payload_len, record[TLS_RECORD_HEADER],
                    get_u24(record + TLS_RECORD_HEADER + 1));
            fflush(stderr);

            int new_len = remove_mlkem768_from_client_hello(
                record, record_len);

            if (new_len < 0) {
                fprintf(stderr, "CH2_MUTATION_REJECTED_UNEXPECTED_LAYOUT\n");
                return -1;
            }

            record_len = (size_t)new_len;
            s->mutated_client_hellos++;
            s->removed_groups++;

            printf("RELAY_CH2_MUTATED=1 REMOVED_GROUP=0x%04x\n",
                   GROUP_MLKEM768);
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

struct seal_observation {
    char *json;
    unsigned char digest[32];
    unsigned int observations;
};

static void observe_hrr_seal(int write_p, int version, int content_type,
                            const void *buf, size_t len, SSL *ssl, void *arg)
{
    static const unsigned char hrr_random[32] = {
        0xcf,0x21,0xad,0x74,0xe5,0x9a,0x61,0x11,
        0xbe,0x1d,0x8c,0x02,0x1e,0x65,0xb8,0x91,
        0xc2,0xa2,0x11,0x16,0x7a,0xbb,0x8c,0x5e,
        0x07,0x9e,0x09,0xe2,0xc8,0xa8,0x33,0x9c
    };
    struct seal_observation *o = arg;
    const unsigned char *p = buf;
    const struct pqc_tls_connection_state *state;
    (void)version;
    if (!write_p || content_type != SSL3_RT_HANDSHAKE || len < 38 ||
        p[0] != SSL3_MT_SERVER_HELLO || memcmp(p + 6, hrr_random, 32))
        return;
    o->observations++;
    state = pqc_tls_adapter_get_state(ssl);
    if (o->observations != 1 || !state || state->callback_count != 1 ||
        !state->first_decision_sealed || !state->first_decision_json)
        return;
    o->json = strdup(state->first_decision_json);
    memcpy(o->digest, state->first_decision_sha256, 32);
}

static int verify_hrr_seal(const struct seal_observation *o,
                           const struct pqc_tls_connection_state *state)
{
    unsigned char digest[32];
    unsigned int n = 0;
    return o->observations == 1 && o->json && state &&
        state->first_decision_sealed && state->first_decision_json &&
        state->first_callback_result == SSL_CLIENT_HELLO_SUCCESS &&
        strcmp(o->json, state->first_decision_json) == 0 &&
        memcmp(o->digest, state->first_decision_sha256, 32) == 0 &&
        EVP_Digest(o->json, strlen(o->json), digest, &n, EVP_sha256(), NULL) == 1 &&
        n == 32 && memcmp(digest, o->digest, 32) == 0;
}

int main(void)
{
    struct seal_observation seal = {0};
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
    printf("F3D_HRR_MUTATION_START\n");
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

    relay.update_ctx = server_ctx;
    relay.updated_config = config;
    relay.updated_config.mode = PQC_B1A;
    relay.update_result = 0;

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
    SSL_set_msg_callback(server_ssl, observe_hrr_seal);
    SSL_set_msg_callback_arg(server_ssl, &seal);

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
     * Both endpoints must reject the modified CH2. The original C3
     * selection must remain recorded, and CH2 must no longer support C3.
     */
    printf("HRR_SEAL_IMMUTABILITY=%s\n", verify_hrr_seal(&seal, state) ? "PASS" : "FAIL");
    if (verify_hrr_seal(&seal, state) && state != NULL &&
        server_result != 1 &&
        task.result != 1 &&
        state->callback_count == 2 &&
        state->selected_config == PQC_C3 &&
        state->config_snapshot_valid &&
        state->config_snapshot.mode == PQC_B1C &&
        relay.update_result == 1 &&
        state->failed &&
        state->failure_alert == SSL_AD_HANDSHAKE_FAILURE &&
        state->second_client_hello_seen &&
        (state->supported_first & PQC_C3_BIT) != 0 &&
        (state->supported_second & PQC_C3_BIT) == 0 &&
        (state->supported_second & PQC_C1_BIT) != 0 &&
        relay.client_hellos == 2 &&
        relay.mutated_client_hellos == 1 &&
        relay.removed_groups == 1 &&
        relay.relay_errors == 0) {
        success = 1;
    }

    /*
     * Verify that a fresh connection observes the updated B1A context
     * configuration, while the preceding HRR connection retained B1C.
     */
    if (success) {
        int next_server_result = -1;
        long next_negotiated_nid = 0;
        int next_negotiated_ok = 0;
        const struct pqc_tls_connection_state *next_state = NULL;
        const char *next_group_name = NULL;

        printf("HRR_SNAPSHOT_RESULT=PASS\n");
        printf("F3D_RESULT=PASS\n");
        fflush(stdout);
        success = 0;

        /* Stop and join the first connection's relay before reusing the context. */
        if (client_pair[0] >= 0)
            shutdown(client_pair[0], SHUT_RDWR);
        if (server_pair[0] >= 0)
            shutdown(server_pair[0], SHUT_RDWR);

        if (relay_started) {
            int stop0 = -1;
            int stop1 = -1;

            fprintf(stderr, "RELAY_STOP_REQUEST\\n");
            fflush(stderr);

            /*
             * Wake the relay even if it is blocked in poll() or recv().
             * The TLS endpoint shutdowns above alone are not a sufficient
             * guarantee that a partial-record read will unblock promptly.
             */
            if (relay.fd[0] >= 0)
                stop0 = shutdown(relay.fd[0], SHUT_RDWR);
            if (relay.fd[1] >= 0)
                stop1 = shutdown(relay.fd[1], SHUT_RDWR);

            fprintf(stderr,
                    "RELAY_SIDE_SHUTDOWN fd0=%d fd1=%d\\n",
                    stop0, stop1);
            fprintf(stderr, "RELAY_JOIN_BEGIN\\n");
            fflush(stderr);

            int join_rc = pthread_join(relay_thread, NULL);

            fprintf(stderr, "RELAY_JOIN_DONE rc=%d\\n", join_rc);
            fflush(stderr);

            if (join_rc != 0)
                goto cleanup;

            relay_started = 0;
        }

        if (client_pair[0] >= 0) {
            close(client_pair[0]);
            client_pair[0] = -1;
        }
        if (client_pair[1] >= 0) {
            close(client_pair[1]);
            client_pair[1] = -1;
        }
        if (server_pair[0] >= 0) {
            close(server_pair[0]);
            server_pair[0] = -1;
        }
        if (server_pair[1] >= 0) {
            close(server_pair[1]);
            server_pair[1] = -1;
        }

        SSL_free(client_ssl);
        SSL_free(server_ssl);
        client_ssl = NULL;
        server_ssl = NULL;

        /*
         * A direct in-process TLS connection uses one socketpair:
         * client and server must be opposite ends of the same pair.
         */
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, client_pair) != 0)
            goto cleanup;

        server_pair[0] = -1;
        server_pair[1] = -1;

        client_ssl = SSL_new(client_ctx);
        server_ssl = SSL_new(server_ctx);
        if (client_ssl == NULL || server_ssl == NULL)
            goto cleanup;

        if (SSL_set_fd(client_ssl, client_pair[0]) != 1 ||
            SSL_set_fd(server_ssl, client_pair[1]) != 1 ||
            SSL_set1_groups_list(client_ssl, "X25519") != 1 ||
            SSL_set1_host(client_ssl, "probe.test") != 1)
            goto cleanup;

        SSL_set_connect_state(client_ssl);
        SSL_set_accept_state(server_ssl);

        task.ssl = client_ssl;
        task.result = -1;

        if (pthread_create(&client_thread, NULL, client_worker, &task) != 0)
            goto cleanup;
        client_started = 1;

        next_server_result = SSL_accept(server_ssl);

        if (pthread_join(client_thread, NULL) != 0)
            goto cleanup;
        client_started = 0;

        next_state = pqc_tls_adapter_get_state(server_ssl);
        if (next_server_result == 1 && task.result == 1)
            next_negotiated_ok = pqc_tls_adapter_verify_negotiated(
                server_ssl, &next_negotiated_nid);

        next_group_name = SSL_get0_group_name(server_ssl);

        printf("NEW_SERVER_RESULT=%d NEW_CLIENT_RESULT=%d\n",
               next_server_result, task.result);

        if (next_state != NULL) {
            printf("NEW_CALLBACK_COUNT=%d NEW_SELECTED_CONFIG=%d\n",
                   next_state->callback_count,
                   next_state->selected_config);
            printf("NEW_SNAPSHOT_VALID=%d NEW_SNAPSHOT_MODE=%d\n",
                   next_state->config_snapshot_valid,
                   next_state->config_snapshot.mode);
        }

        printf("NEW_NEGOTIATED_GROUP=%s NID=%ld VERIFIED=%d\n",
               next_group_name != NULL ? next_group_name : "(null)",
               next_negotiated_nid, next_negotiated_ok);

        if (next_server_result == 1 &&
            task.result == 1 &&
            next_state != NULL &&
            next_state->callback_count == 1 &&
            next_state->selected_config == PQC_C1 &&
            !next_state->failed &&
            next_state->config_snapshot_valid &&
            next_state->config_snapshot.mode == PQC_B1A &&
            next_negotiated_ok) {
            success = 1;
        }

        printf("NEW_CONNECTION_RESULT=%s\n",
               success ? "PASS" : "FAIL");
        fflush(stdout);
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
    printf("SNAPSHOT_SUITE_RESULT=%s\n", success ? "PASS" : "FAIL");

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

    free(seal.json);
    return success ? 0 : 1;
}
