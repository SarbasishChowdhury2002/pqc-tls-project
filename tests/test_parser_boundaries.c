#include "client_hello_parser.h"

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static unsigned int checks = 0;
static unsigned int failures = 0;

#define CHECK(cond, msg) do { \
    ++checks; \
    if (!(cond)) { \
        ++failures; \
        fprintf(stderr, "FAIL: %s\n", msg); \
    } \
} while (0)

static void check_groups(
    int present, const unsigned char *buf, size_t len,
    enum pqc_parse_status expected, const char *name)
{
    struct pqc_group_list out = { NULL, 0 };
    enum pqc_parse_status actual =
        pqc_parse_supported_groups(present, buf, len, &out);

    CHECK(actual == expected, name);

    if (actual == PQC_PARSE_OK)
        CHECK(out.ids != NULL && out.count > 0,
              "successful groups output is populated");
    else
        CHECK(out.ids == NULL && out.count == 0,
              "failed groups output is empty");

    pqc_group_list_free(&out);
    CHECK(out.ids == NULL && out.count == 0,
          "groups free resets output");
}

static void check_shares(
    int present, const unsigned char *buf, size_t len,
    enum pqc_parse_status expected, const char *name)
{
    struct pqc_key_share_list out = { NULL, 0 };
    enum pqc_parse_status actual =
        pqc_parse_client_key_share(present, buf, len, &out);

    CHECK(actual == expected, name);

    if (actual == PQC_PARSE_OK) {
        CHECK((out.count == 0) == (out.entries == NULL),
              "successful shares output is consistent");
    } else {
        CHECK(out.entries == NULL && out.count == 0,
              "failed shares output is empty");
    }

    pqc_key_share_list_free(&out);
    CHECK(out.entries == NULL && out.count == 0,
          "shares free resets output");
}

static void test_supported_groups_boundaries(void)
{
    const unsigned char one[] = {0x00, 0x02, 0x00, 0x1d};
    const unsigned char empty[] = {0x00, 0x00};
    const unsigned char odd[] = {0x00, 0x03, 0x00, 0x1d, 0x00};
    const unsigned char mismatch_short[] = {0x00, 0x02, 0x00};
    const unsigned char mismatch_long[] = {0x00, 0x01, 0x00, 0x1d};
    const unsigned char duplicate[] = {
        0x00, 0x04, 0x00, 0x1d, 0x00, 0x1d
    };
    const unsigned char truncated[] = {0x00};

    check_groups(0, NULL, 0, PQC_PARSE_MISSING_REQUIRED,
                 "absent supported_groups rejected");
    check_groups(1, NULL, 0, PQC_PARSE_MALFORMED,
                 "NULL supported_groups rejected");
    check_groups(1, truncated, 1, PQC_PARSE_MALFORMED,
                 "one-byte supported_groups rejected");
    check_groups(1, empty, sizeof(empty), PQC_PARSE_MALFORMED,
                 "empty supported_groups rejected");
    check_groups(1, odd, sizeof(odd), PQC_PARSE_MALFORMED,
                 "odd vector length rejected");
    check_groups(1, mismatch_short, sizeof(mismatch_short),
                 PQC_PARSE_MALFORMED, "short vector rejected");
    check_groups(1, mismatch_long, sizeof(mismatch_long),
                 PQC_PARSE_MALFORMED, "long vector rejected");
    check_groups(1, duplicate, sizeof(duplicate),
                 PQC_PARSE_DUPLICATE_GROUP, "duplicate group rejected");
    check_groups(1, one, sizeof(one), PQC_PARSE_OK,
                 "minimum valid supported_groups accepted");
}

static void test_key_share_boundaries(void)
{
    const unsigned char empty[] = {0x00, 0x00};
    const unsigned char zero_key[] = {
        0x00, 0x04, 0x00, 0x1d, 0x00, 0x00
    };
    const unsigned char missing_key_byte[] = {
        0x00, 0x05, 0x00, 0x1d, 0x00, 0x01
    };
    const unsigned char exact_one_byte[] = {
        0x00, 0x05, 0x00, 0x1d, 0x00, 0x01, 0xaa
    };
    const unsigned char duplicate[] = {
        0x00, 0x0a,
        0x00, 0x1d, 0x00, 0x01, 0xaa,
        0x00, 0x1d, 0x00, 0x01, 0xbb
    };
    const unsigned char mismatch[] = {0x00, 0x06, 0x00, 0x1d, 0x00};

    unsigned char partial[5];
    size_t available;

    check_shares(0, NULL, 0, PQC_PARSE_OK,
                 "absent key_share accepted");
    check_shares(1, NULL, 0, PQC_PARSE_MALFORMED,
                 "NULL present key_share rejected");
    check_shares(1, empty, sizeof(empty), PQC_PARSE_OK,
                 "empty key_share accepted");

    for (available = 1; available <= 3; ++available) {
        partial[0] = 0;
        partial[1] = (unsigned char)available;
        memset(partial + 2, 0, available);

        check_shares(1, partial, 2 + available,
                     PQC_PARSE_MALFORMED,
                     "truncated key_share entry header rejected");
    }

    check_shares(1, zero_key, sizeof(zero_key),
                 PQC_PARSE_MALFORMED, "zero-length key rejected");
    check_shares(1, missing_key_byte, sizeof(missing_key_byte),
                 PQC_PARSE_MALFORMED, "truncated key exchange rejected");
    check_shares(1, exact_one_byte, sizeof(exact_one_byte),
                 PQC_PARSE_OK, "exact one-byte key exchange accepted");
    check_shares(1, duplicate, sizeof(duplicate),
                 PQC_PARSE_DUPLICATE_GROUP, "duplicate share rejected");
    check_shares(1, mismatch, sizeof(mismatch),
                 PQC_PARSE_MALFORMED, "inconsistent share vector rejected");
}

static void test_maximum_supported_groups_vector(void)
{
    const size_t vector_len = 65534U;
    const size_t count = vector_len / 2U;
    const size_t ext_len = vector_len + 2U;
    unsigned char *buf = malloc(ext_len);
    struct pqc_group_list out = { NULL, 0 };
    size_t i;

    CHECK(buf != NULL, "allocate maximum supported_groups vector");
    if (buf == NULL)
        return;

    buf[0] = 0xff;
    buf[1] = 0xfe;

    for (i = 0; i < count; ++i) {
        buf[2 + 2 * i] = (unsigned char)(i >> 8);
        buf[3 + 2 * i] = (unsigned char)i;
    }

    CHECK(pqc_parse_supported_groups(1, buf, ext_len, &out)
          == PQC_PARSE_OK, "maximum even supported_groups vector accepted");
    CHECK(out.count == count, "maximum supported_groups count retained");

    if (out.count == count) {
        CHECK(out.ids[0] == 0, "first maximum-vector ID retained");
        CHECK(out.ids[count - 1] == count - 1,
              "last maximum-vector ID retained");
    }

    pqc_group_list_free(&out);
    free(buf);
}

static void test_maximum_key_share_vector(void)
{
    const size_t vector_len = 65535U;
    const size_t count = vector_len / 5U;
    const size_t ext_len = vector_len + 2U;
    unsigned char *buf = malloc(ext_len);
    struct pqc_key_share_list out = { NULL, 0 };
    size_t offset = 2;
    size_t i;

    CHECK(buf != NULL, "allocate maximum key_share vector");
    if (buf == NULL)
        return;

    buf[0] = 0xff;
    buf[1] = 0xff;

    for (i = 0; i < count; ++i) {
        buf[offset] = (unsigned char)(i >> 8);
        buf[offset + 1] = (unsigned char)i;
        buf[offset + 2] = 0;
        buf[offset + 3] = 1;
        buf[offset + 4] = 0xaa;
        offset += 5;
    }

    CHECK(offset == ext_len, "maximum key_share vector length constructed");
    CHECK(pqc_parse_client_key_share(1, buf, ext_len, &out)
          == PQC_PARSE_OK, "maximum key_share vector accepted");
    CHECK(out.count == count, "maximum key_share count retained");

    if (out.count == count) {
        CHECK(out.entries[0].group_id == 0,
              "first maximum key_share ID retained");
        CHECK(out.entries[count - 1].group_id == count - 1,
              "last maximum key_share ID retained");
    }

    pqc_key_share_list_free(&out);
    free(buf);
}

int main(void)
{
    test_supported_groups_boundaries();
    test_key_share_boundaries();
    test_maximum_supported_groups_vector();
    test_maximum_key_share_vector();

    printf("BOUNDARY_CHECKS=%u\n", checks);
    printf("BOUNDARY_FAILURES=%u\n", failures);

    if (failures != 0) {
        printf("BOUNDARY_RESULT=FAIL\n");
        return EXIT_FAILURE;
    }

    printf("BOUNDARY_RESULT=PASS\n");
    return EXIT_SUCCESS;
}
