#include "client_hello_parser.h"

#include <stdio.h>
#include <stdlib.h>

static unsigned int checks;
static unsigned int failures;

#define CHECK(condition, message) do { \
    ++checks; \
    if (!(condition)) { \
        ++failures; \
        fprintf(stderr, "FAIL: %s\n", message); \
    } \
} while (0)

static void test_supported_groups(void)
{
    const unsigned char valid[] = {
        0x00, 0x06, 0x11, 0xec, 0x00, 0x1d, 0x02, 0x01
    };
    const unsigned char unknown[] = { 0x00, 0x02, 0xaa, 0xaa };
    const unsigned char empty[] = { 0x00, 0x00 };
    const unsigned char odd[] = { 0x00, 0x03, 0x00, 0x1d, 0x00 };
    const unsigned char duplicate[] = {
        0x00, 0x04, 0x00, 0x1d, 0x00, 0x1d
    };
    struct pqc_group_list list = { NULL, 0 };

    CHECK(pqc_parse_supported_groups(1, valid, sizeof(valid), &list)
          == PQC_PARSE_OK, "valid supported_groups parses");
    CHECK(list.count == 3, "three supported groups parsed");
    if (list.count == 3) {
        CHECK(list.ids[0] == PQC_GROUP_X25519MLKEM768,
              "first group preserved");
        CHECK(list.ids[1] == PQC_GROUP_X25519,
              "second group preserved");
        CHECK(list.ids[2] == PQC_GROUP_MLKEM768,
              "third group preserved");
    }
    pqc_group_list_free(&list);

    CHECK(pqc_parse_supported_groups(1, unknown, sizeof(unknown), &list)
          == PQC_PARSE_OK, "unknown group is accepted");
    CHECK(list.count == 1 && list.ids[0] == 0xaaaa,
          "unknown group ID preserved");
    pqc_group_list_free(&list);

    CHECK(pqc_parse_supported_groups(0, NULL, 0, &list)
          == PQC_PARSE_MISSING_REQUIRED, "missing supported_groups rejected");
    CHECK(pqc_parse_supported_groups(1, NULL, 0, &list)
          == PQC_PARSE_MALFORMED, "null extension rejected");
    CHECK(pqc_parse_supported_groups(1, empty, sizeof(empty), &list)
          == PQC_PARSE_MALFORMED, "empty supported_groups rejected");
    CHECK(pqc_parse_supported_groups(1, odd, sizeof(odd), &list)
          == PQC_PARSE_MALFORMED, "odd vector length rejected");
    CHECK(pqc_parse_supported_groups(1, duplicate, sizeof(duplicate), &list)
          == PQC_PARSE_DUPLICATE_GROUP, "duplicate group rejected");
}

static void test_key_shares(void)
{
    const unsigned char valid[] = {
        0x00, 0x0b,
        0x00, 0x1d, 0x00, 0x02, 0xaa, 0xbb,
        0x02, 0x01, 0x00, 0x01, 0xcc
    };
    const unsigned char empty[] = { 0x00, 0x00 };
    const unsigned char zero_key[] = {
        0x00, 0x04, 0x00, 0x1d, 0x00, 0x00
    };
    const unsigned char truncated[] = {
        0x00, 0x03, 0x00, 0x1d, 0x00
    };
    const unsigned char duplicate[] = {
        0x00, 0x0a,
        0x00, 0x1d, 0x00, 0x01, 0xaa,
        0x00, 0x1d, 0x00, 0x01, 0xbb
    };
    struct pqc_key_share_list list = { NULL, 0 };

    CHECK(pqc_parse_client_key_share(1, valid, sizeof(valid), &list)
          == PQC_PARSE_OK, "valid key_share parses");
    CHECK(list.count == 2, "two key shares parsed");
    if (list.count == 2) {
        CHECK(list.entries[0].group_id == PQC_GROUP_X25519,
              "first key-share group retained");
        CHECK(list.entries[0].key_exchange_len == 2,
              "first key length retained");
        CHECK(list.entries[1].group_id == PQC_GROUP_MLKEM768,
              "second key-share group retained");
    }
    pqc_key_share_list_free(&list);

    CHECK(pqc_parse_client_key_share(1, empty, sizeof(empty), &list)
          == PQC_PARSE_OK, "empty key-share vector accepted");
    CHECK(list.count == 0, "empty vector has zero immediate shares");

    CHECK(pqc_parse_client_key_share(0, NULL, 0, &list)
          == PQC_PARSE_OK, "absent key_share accepted as no immediate shares");
    CHECK(list.count == 0, "absent key_share has zero immediate shares");

    CHECK(pqc_parse_client_key_share(1, NULL, 0, &list)
          == PQC_PARSE_MALFORMED, "null present key_share rejected");
    CHECK(pqc_parse_client_key_share(1, zero_key, sizeof(zero_key), &list)
          == PQC_PARSE_MALFORMED, "zero-length key exchange rejected");
    CHECK(pqc_parse_client_key_share(1, truncated, sizeof(truncated), &list)
          == PQC_PARSE_MALFORMED, "truncated entry rejected");
    CHECK(pqc_parse_client_key_share(1, duplicate, sizeof(duplicate), &list)
          == PQC_PARSE_DUPLICATE_GROUP, "duplicate key-share group rejected");
}

static void test_mask_derivation(void)
{
    const unsigned char groups_ext[] = {
        0x00, 0x08,
        0x11, 0xec, 0x00, 0x1d, 0x02, 0x01, 0xaa, 0xaa
    };
    const unsigned char shares_ext[] = {
        0x00, 0x0b,
        0x11, 0xec, 0x00, 0x02, 0xaa, 0xbb,
        0xaa, 0xaa, 0x00, 0x01, 0xcc
    };
    struct pqc_group_list groups = { NULL, 0 };
    struct pqc_key_share_list shares = { NULL, 0 };
    pqc_mask_t supported = 0, immediate = 0;

    CHECK(pqc_parse_supported_groups(1, groups_ext, sizeof(groups_ext), &groups)
          == PQC_PARSE_OK, "mask test supported_groups parses");
    CHECK(pqc_parse_client_key_share(1, shares_ext, sizeof(shares_ext), &shares)
          == PQC_PARSE_OK, "mask test key_share parses");

    pqc_derive_config_masks(&groups, &shares, &supported, &immediate);

    CHECK(supported == PQC_ALL_CONFIGS,
          "three recognized groups map to supported mask");
    CHECK(immediate == PQC_C2_BIT,
          "only C2 is immediately available");
    CHECK((immediate & (pqc_mask_t)~supported) == 0,
          "immediate mask is subset of supported mask");

    pqc_group_list_free(&groups);
    pqc_key_share_list_free(&shares);
}

int main(void)
{
    test_supported_groups();
    test_key_shares();
    test_mask_derivation();

    printf("PARSER_CHECKS=%u\n", checks);
    printf("PARSER_FAILURES=%u\n", failures);

    if (failures != 0) {
        printf("PARSER_RESULT=FAIL\n");
        return EXIT_FAILURE;
    }

    printf("PARSER_RESULT=PASS\n");
    return EXIT_SUCCESS;
}
