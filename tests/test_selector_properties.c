#include "selector.h"

#include <stdio.h>
#include <stdlib.h>

static unsigned long checks;
static unsigned long failures;

static void check(int condition, const char *message)
{
    ++checks;
    if (!condition) {
        ++failures;
        fprintf(stderr, "FAIL: %s\n", message);
    }
}

static int selected_bit(struct pqc_selection s)
{
    if (s.status != PQC_STATUS_OK || s.selected_config < 0)
        return 0;
    return 1 << s.selected_config;
}

static void test_b3_reduces_to_b2_at_zero_loss(void)
{
    unsigned int valid, immediate;

    for (valid = 1; valid <= PQC_ALL_CONFIGS; ++valid) {
        for (immediate = 0; immediate <= PQC_ALL_CONFIGS; ++immediate) {
            struct pqc_selection b2, b3;

            if ((immediate & ~valid) != 0)
                continue;

            b2 = pqc_select((pqc_mask_t)valid,
                            (pqc_mask_t)immediate,
                            PQC_B2, 0.0, NULL);

            b3 = pqc_select((pqc_mask_t)valid,
                            (pqc_mask_t)immediate,
                            PQC_B3, 0.0, NULL);

            check(b2.status == b3.status &&
                  b2.selected_config == b3.selected_config,
                  "B3 at zero loss equals B2 for every valid/immediate set");
        }
    }
}

static void test_b3_positive_loss_ordering(void)
{
    static const unsigned int fixtures[][3] = {
        { 10, 20, 30 },
        { 30, 20, 10 },
        { 10, 10, 10 },
        { 20, 10, 10 }
    };
    static const double probabilities[] = { 0.0001, 0.01, 0.2, 0.8 };

    unsigned int valid, immediate;
    size_t f, p;

    for (valid = 1; valid <= PQC_ALL_CONFIGS; ++valid) {
        for (immediate = 0; immediate <= PQC_ALL_CONFIGS; ++immediate) {
            struct pqc_selection b2;

            if ((immediate & ~valid) != 0)
                continue;

            b2 = pqc_select((pqc_mask_t)valid,
                            (pqc_mask_t)immediate,
                            PQC_B2, 0.0, NULL);

            for (f = 0; f < sizeof(fixtures) / sizeof(fixtures[0]); ++f) {
                unsigned int min_n = 0;
                unsigned int c;
                int minimum_set = 0;
                struct pqc_selection first = { PQC_STATUS_INVALID_ARGUMENT,
                                               0, -1 };

                for (c = 0; c < 3; ++c) {
                    if (!(valid & (1u << c)))
                        continue;

                    if (minimum_set == 0 || fixtures[f][c] < min_n) {
                        min_n = fixtures[f][c];
                        minimum_set = (int)(1u << c);
                    } else if (fixtures[f][c] == min_n) {
                        minimum_set |= (int)(1u << c);
                    }
                }

                for (p = 0; p < sizeof(probabilities) / sizeof(probabilities[0]); ++p) {
                    struct pqc_selection b3 = pqc_select(
                        (pqc_mask_t)valid,
                        (pqc_mask_t)immediate,
                        PQC_B3,
                        probabilities[p],
                        fixtures[f]
                    );

                    check(b3.status == PQC_STATUS_OK,
                          "B3 positive-loss selection succeeds");

                    check((selected_bit(b3) & minimum_set) != 0,
                          "B3 positive-loss choice has minimum n");

                    if (p == 0)
                        first = b3;
                    else
                        check(b3.selected_config == first.selected_config,
                              "B3 choice is invariant to positive p magnitude");
                }

                if (b2.status == PQC_STATUS_OK &&
                    (selected_bit(b2) & minimum_set) != 0) {
                    struct pqc_selection b3 = pqc_select(
                        (pqc_mask_t)valid,
                        (pqc_mask_t)immediate,
                        PQC_B3, 0.01, fixtures[f]
                    );

                    check(b3.selected_config == b2.selected_config,
                          "B3 does not change B2 choice when B2 is minimum-n");
                }
            }
        }
    }
}

static void test_authorization_monotonicity(void)
{
    unsigned int supported;
    int p, m;

    for (supported = 0; supported <= PQC_ALL_CONFIGS; ++supported) {
        for (m = PQC_M0; m <= PQC_M2; ++m) {
            pqc_mask_t p0 = 0, p1 = 0, p2 = 0;

            (void)pqc_compute_valid((pqc_mask_t)supported,
                                    PQC_P0, (enum pqc_migration)m, &p0);
            (void)pqc_compute_valid((pqc_mask_t)supported,
                                    PQC_P1, (enum pqc_migration)m, &p1);
            (void)pqc_compute_valid((pqc_mask_t)supported,
                                    PQC_P2, (enum pqc_migration)m, &p2);

            check((p1 & (pqc_mask_t)~p0) == 0,
                  "P1 authorization is subset of P0");
            check((p2 & (pqc_mask_t)~p1) == 0,
                  "P2 authorization is subset of P1");
        }

        for (p = PQC_P0; p <= PQC_P2; ++p) {
            pqc_mask_t m0 = 0, m1 = 0, m2 = 0;

            (void)pqc_compute_valid((pqc_mask_t)supported,
                                    (enum pqc_policy)p, PQC_M0, &m0);
            (void)pqc_compute_valid((pqc_mask_t)supported,
                                    (enum pqc_policy)p, PQC_M1, &m1);
            (void)pqc_compute_valid((pqc_mask_t)supported,
                                    (enum pqc_policy)p, PQC_M2, &m2);

            check((m1 & (pqc_mask_t)~m0) == 0,
                  "M1 authorization is subset of M0");
            check((m2 & (pqc_mask_t)~m1) == 0,
                  "M2 authorization is subset of M1");
        }
    }
}


/*
 * Ratified T-10 calibration input:
 * C1=4, C2=5, C3=5 TCP payload-bearing handshake segments.
 * This is a measured fixture, not a synthetic ordering example.
 */
static void test_b3_measured_calibration_vector(void)
{
    static const unsigned int measured_n[3] = { 4, 5, 5 };
    static const double positive_probabilities[] = {
        0.000001, 0.001, 0.01, 0.2, 0.8
    };
    unsigned int valid, immediate;
    size_t p;

    for (valid = 1; valid <= PQC_ALL_CONFIGS; ++valid) {
        for (immediate = 0; immediate <= PQC_ALL_CONFIGS; ++immediate) {
            struct pqc_selection b2, b3_zero;

            if ((immediate & ~valid) != 0)
                continue;

            b2 = pqc_select((pqc_mask_t)valid,
                            (pqc_mask_t)immediate,
                            PQC_B2, 0.0, NULL);
            b3_zero = pqc_select((pqc_mask_t)valid,
                                 (pqc_mask_t)immediate,
                                 PQC_B3, 0.0, NULL);

            check(b2.status == b3_zero.status &&
                  b2.selected_config == b3_zero.selected_config,
                  "measured vector: B3 at p=0 equals B2");

            for (p = 0;
                 p < sizeof(positive_probabilities) /
                     sizeof(positive_probabilities[0]);
                 ++p) {
                struct pqc_selection result = pqc_select(
                    (pqc_mask_t)valid,
                    (pqc_mask_t)immediate,
                    PQC_B3,
                    positive_probabilities[p],
                    measured_n
                );
                int expected;

                if (valid & PQC_C1_BIT) {
                    /* n(C1)=4 is strictly below n(C2)=n(C3)=5. */
                    expected = PQC_C1;
                } else {
                    /*
                     * The admissible candidates are a subset of C2/C3,
                     * whose measured counts tie at 5. Apply the B2
                     * immediate-share then C3>C2 tie-break.
                     */
                    if ((valid & immediate & PQC_C3_BIT) != 0)
                        expected = PQC_C3;
                    else if ((valid & immediate & PQC_C2_BIT) != 0)
                        expected = PQC_C2;
                    else if ((valid & PQC_C3_BIT) != 0)
                        expected = PQC_C3;
                    else
                        expected = PQC_C2;
                }

                check(result.status == PQC_STATUS_OK,
                      "measured vector: positive-loss selection succeeds");
                check(result.selected_config == expected,
                      "measured vector: selected config follows 4,5,5 and B2 tie-break");
            }
        }
    }
}

int main(void)
{
    test_b3_reduces_to_b2_at_zero_loss();
    test_b3_positive_loss_ordering();
    test_b3_measured_calibration_vector();
    test_authorization_monotonicity();

    printf("E0A_PROPERTY_CHECKS=%lu\n", checks);
    printf("E0A_PROPERTY_FAILURES=%lu\n", failures);

    if (failures != 0) {
        printf("E0A_PROPERTY_RESULT=FAIL\n");
        return EXIT_FAILURE;
    }

    printf("E0A_PROPERTY_RESULT=PASS\n");
    return EXIT_SUCCESS;
}
