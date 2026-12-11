#include "client_hello_parser.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ITERATIONS 250000U
#define MAX_INPUT 256U

static uint32_t rng_state = UINT32_C(0x20261211);
static unsigned long checks = 0;

static uint32_t next_random(void)
{
    uint32_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    rng_state = x;
    return x;
}

static void fail(const char *message, unsigned int iteration)
{
    fprintf(stderr, "FUZZ_FAILURE iteration=%u: %s\n",
            iteration, message);
    exit(EXIT_FAILURE);
}

static void check_status(enum pqc_parse_status status,
                         unsigned int iteration)
{
    if (status < PQC_PARSE_OK || status > PQC_PARSE_NO_MEMORY)
        fail("invalid parser status", iteration);
    ++checks;
}

static void check_groups(const struct pqc_group_list *list,
                         enum pqc_parse_status status,
                         unsigned int iteration)
{
    if (status == PQC_PARSE_OK) {
        if (list->count == 0 || list->ids == NULL)
            fail("invalid successful supported_groups output", iteration);
    } else {
        if (list->count != 0 || list->ids != NULL)
            fail("failed supported_groups left allocated output", iteration);
    }
    ++checks;
}

static void check_shares(const struct pqc_key_share_list *list,
                         enum pqc_parse_status status,
                         unsigned int iteration)
{
    if (status == PQC_PARSE_OK) {
        if ((list->count == 0) != (list->entries == NULL))
            fail("invalid successful key_share output", iteration);
    } else {
        if (list->count != 0 || list->entries != NULL)
            fail("failed key_share left allocated output", iteration);
    }
    ++checks;
}

static size_t make_validish_groups(unsigned char *buf)
{
    size_t count = 1U + (next_random() % 32U);
    size_t i;

    buf[0] = (unsigned char)(((count * 2U) >> 8) & 0xffU);
    buf[1] = (unsigned char)((count * 2U) & 0xffU);

    for (i = 0; i < count; ++i) {
        uint16_t id = (uint16_t)next_random();
        buf[2U + 2U * i] = (unsigned char)(id >> 8);
        buf[3U + 2U * i] = (unsigned char)id;
    }

    return 2U + count * 2U;
}

static size_t make_validish_shares(unsigned char *buf)
{
    size_t count = 1U + (next_random() % 8U);
    size_t offset = 2U;
    size_t i;

    for (i = 0; i < count; ++i) {
        size_t key_len = 1U + (next_random() % 16U);
        uint16_t group = (uint16_t)next_random();
        size_t j;

        buf[offset] = (unsigned char)(group >> 8);
        buf[offset + 1U] = (unsigned char)group;
        buf[offset + 2U] = (unsigned char)(key_len >> 8);
        buf[offset + 3U] = (unsigned char)key_len;

        for (j = 0; j < key_len; ++j)
            buf[offset + 4U + j] = (unsigned char)next_random();

        offset += 4U + key_len;
    }

    buf[0] = (unsigned char)(((offset - 2U) >> 8) & 0xffU);
    buf[1] = (unsigned char)((offset - 2U) & 0xffU);

    return offset;
}

int main(void)
{
    unsigned int iteration;

    for (iteration = 0; iteration < ITERATIONS; ++iteration) {
        unsigned char input[MAX_INPUT + 2U];
        size_t len = next_random() % (MAX_INPUT + 1U);
        size_t i;
        int present = (int)(next_random() & 1U);

        struct pqc_group_list groups = { NULL, 0 };
        struct pqc_key_share_list shares = { NULL, 0 };

        enum pqc_parse_status gs, ks;

        for (i = 0; i < sizeof(input); ++i)
            input[i] = (unsigned char)next_random();

        /* Mix arbitrary bytes with length-consistent inputs. */
        switch (iteration % 8U) {
        case 0:
            len = make_validish_groups(input);
            break;
        case 1:
            len = make_validish_shares(input);
            break;
        case 2:
        case 3:
            if (len >= 2U) {
                size_t vector_len = len - 2U;
                input[0] = (unsigned char)(vector_len >> 8);
                input[1] = (unsigned char)vector_len;
            }
            break;
        default:
            break;
        }

        gs = pqc_parse_supported_groups(
            present, input, len, &groups);

        check_status(gs, iteration);
        check_groups(&groups, gs, iteration);

        ks = pqc_parse_client_key_share(
            present, input, len, &shares);

        check_status(ks, iteration);
        check_shares(&shares, ks, iteration);

        /* Verify configuration-mask invariants on successful parses. */
        if (gs == PQC_PARSE_OK && ks == PQC_PARSE_OK) {
            pqc_mask_t supported = 0;
            pqc_mask_t immediate = 0;

            pqc_derive_config_masks(
                &groups, &shares, &supported, &immediate);

            if ((supported & (pqc_mask_t)~PQC_ALL_CONFIGS) != 0)
                fail("unsupported bit in supported mask", iteration);

            if ((immediate & (pqc_mask_t)~supported) != 0)
                fail("immediate mask is not a subset", iteration);

            ++checks;
        }

        pqc_group_list_free(&groups);
        pqc_key_share_list_free(&shares);

        /* Exercise NULL-output handling. */
        if (iteration % 32U == 0U) {
            if (pqc_parse_supported_groups(
                    1, input, len, NULL) != PQC_PARSE_MALFORMED)
                fail("NULL supported_groups output not rejected",
                     iteration);

            if (pqc_parse_client_key_share(
                    1, input, len, NULL) != PQC_PARSE_MALFORMED)
                fail("NULL key_share output not rejected",
                     iteration);

            checks += 2;
        }
    }

    printf("FUZZ_ITERATIONS=%u\n", ITERATIONS);
    printf("FUZZ_CHECKS=%lu\n", checks);
    printf("FUZZ_SEED=0x20261211\n");
    printf("FUZZ_RESULT=PASS\n");

    return EXIT_SUCCESS;
}
