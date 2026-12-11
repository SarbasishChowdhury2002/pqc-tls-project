#include "selector.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>

#define ARRAY_LEN(a) (sizeof(a) / sizeof((a)[0]))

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

static pqc_mask_t reference_policy_mask(enum pqc_policy p)
{
    switch (p) {
    case PQC_P0: return PQC_ALL_CONFIGS;
    case PQC_P1: return (pqc_mask_t)(PQC_C2_BIT | PQC_C3_BIT);
    case PQC_P2: return PQC_C3_BIT;
    default: return 0;
    }
}

static pqc_mask_t reference_migration_mask(enum pqc_migration m)
{
    switch (m) {
    case PQC_M0: return PQC_ALL_CONFIGS;
    case PQC_M1: return (pqc_mask_t)(PQC_C2_BIT | PQC_C3_BIT);
    case PQC_M2: return PQC_C3_BIT;
    default: return 0;
    }
}

static int reference_b2(pqc_mask_t candidates, pqc_mask_t immediate)
{
    static const int order[] = { PQC_C3, PQC_C2, PQC_C1 };
    size_t i;

    for (i = 0; i < ARRAY_LEN(order); ++i) {
        pqc_mask_t bit = (pqc_mask_t)(1u << order[i]);
        if ((candidates & bit) && (immediate & bit))
            return order[i];
    }

    for (i = 0; i < ARRAY_LEN(order); ++i) {
        pqc_mask_t bit = (pqc_mask_t)(1u << order[i]);
        if (candidates & bit)
            return order[i];
    }

    return -1;
}

static struct pqc_selection reference_select(
    pqc_mask_t valid,
    pqc_mask_t immediate,
    enum pqc_mode mode,
    double p,
    const unsigned int n[3])
{
    int fixed = -1;
    int selected;
    unsigned int i;
    unsigned int min_n = 0;
    pqc_mask_t min_set = 0;

    if (valid == 0)
        return (struct pqc_selection) {
            PQC_STATUS_EMPTY_VALID_SET, valid, -1
        };

    if (mode == PQC_B1A) fixed = PQC_C1;
    if (mode == PQC_B1B) fixed = PQC_C2;
    if (mode == PQC_B1C) fixed = PQC_C3;

    if (fixed >= 0) {
        pqc_mask_t bit = (pqc_mask_t)(1u << fixed);
        if (!(valid & bit))
            return (struct pqc_selection) {
                PQC_STATUS_STATIC_TARGET_INADMISSIBLE, valid, -1
            };
        return (struct pqc_selection) { PQC_STATUS_OK, valid, fixed };
    }

    if (mode == PQC_B2 || p == 0.0) {
        selected = reference_b2(valid, immediate);
        return (struct pqc_selection) {
            PQC_STATUS_OK, valid, selected
        };
    }

    for (i = 0; i < 3; ++i) {
        pqc_mask_t bit = (pqc_mask_t)(1u << i);

        if (!(valid & bit))
            continue;

        if (min_set == 0 || n[i] < min_n) {
            min_n = n[i];
            min_set = bit;
        } else if (n[i] == min_n) {
            min_set = (pqc_mask_t)(min_set | bit);
        }
    }

    selected = reference_b2(min_set, immediate);
    return (struct pqc_selection) {
        PQC_STATUS_OK, valid, selected
    };
}

static void test_authorization(void)
{
    unsigned int supported;
    int p, m;

    for (supported = 0; supported <= PQC_ALL_CONFIGS; ++supported) {
        for (p = PQC_P0; p <= PQC_P2; ++p) {
            for (m = PQC_M0; m <= PQC_M2; ++m) {
                pqc_mask_t actual = 0xff;
                pqc_mask_t expected = (pqc_mask_t)(
                    supported &
                    reference_policy_mask((enum pqc_policy)p) &
                    reference_migration_mask((enum pqc_migration)m)
                );
                enum pqc_status status = pqc_compute_valid(
                    (pqc_mask_t)supported,
                    (enum pqc_policy)p,
                    (enum pqc_migration)m,
                    &actual
                );

                check(actual == expected,
                      "authorization mask matches independent reference");

                check(status == (expected
                      ? PQC_STATUS_OK
                      : PQC_STATUS_EMPTY_VALID_SET),
                      "authorization status matches valid-set emptiness");
            }
        }
    }

    {
        pqc_mask_t out = 0;
        check(pqc_compute_valid(PQC_ALL_CONFIGS, PQC_P0, PQC_M0, NULL)
              == PQC_STATUS_INVALID_ARGUMENT,
              "null authorization output rejected");

        check(pqc_compute_valid(0x80, PQC_P0, PQC_M0, &out)
              == PQC_STATUS_INVALID_ARGUMENT,
              "unknown supported-mask bits rejected");

        check(pqc_compute_valid(PQC_ALL_CONFIGS,
                                (enum pqc_policy)99, PQC_M0, &out)
              == PQC_STATUS_INVALID_ARGUMENT,
              "invalid policy rejected");

        check(pqc_compute_valid(PQC_ALL_CONFIGS,
                                PQC_P0, (enum pqc_migration)99, &out)
              == PQC_STATUS_INVALID_ARGUMENT,
              "invalid migration state rejected");
    }
}

static void test_selection_exhaustive(void)
{
    static const double losses[] = { 0.0, 0.001, 0.01, 0.05 };

    /* Generic synthetic fixtures; calibrated vector is tested separately below. */
    static const unsigned int fixtures[][3] = {
        { 10, 20, 30 },
        { 30, 20, 10 },
        { 10, 10, 10 },
        { 20, 10, 10 }
    };

    unsigned int supported;
    int p, m, mode;
    size_t li, fi;
    unsigned int immediate;

    for (supported = 0; supported <= PQC_ALL_CONFIGS; ++supported) {
        for (p = PQC_P0; p <= PQC_P2; ++p) {
            for (m = PQC_M0; m <= PQC_M2; ++m) {
                pqc_mask_t valid = 0;

                (void)pqc_compute_valid(
                    (pqc_mask_t)supported,
                    (enum pqc_policy)p,
                    (enum pqc_migration)m,
                    &valid
                );

                /* Enumerate every possible immediate subset of valid. */
                for (immediate = 0; immediate <= PQC_ALL_CONFIGS;
                     ++immediate) {
                    if (((pqc_mask_t)immediate &
                         (pqc_mask_t)~valid) != 0)
                        continue;

                    for (mode = PQC_B1A; mode <= PQC_B3; ++mode) {
                        for (li = 0; li < ARRAY_LEN(losses); ++li) {
                            for (fi = 0; fi < ARRAY_LEN(fixtures); ++fi) {
                                struct pqc_selection actual = pqc_select(
                                    valid,
                                    (pqc_mask_t)immediate,
                                    (enum pqc_mode)mode,
                                    losses[li],
                                    fixtures[fi]
                                );

                                struct pqc_selection expected =
                                    reference_select(
                                        valid,
                                        (pqc_mask_t)immediate,
                                        (enum pqc_mode)mode,
                                        losses[li],
                                        fixtures[fi]
                                    );

                                check(actual.status == expected.status,
                                      "selection status matches reference");

                                check(actual.valid == expected.valid,
                                      "selection returns unchanged valid set");

                                check(actual.selected_config ==
                                      expected.selected_config,
                                      "selected configuration matches reference");

                                if (actual.status == PQC_STATUS_OK) {
                                    pqc_mask_t chosen = (pqc_mask_t)(
                                        1u << actual.selected_config
                                    );
                                    check((valid & chosen) != 0,
                                          "successful choice is policy-admissible");
                                } else {
                                    check(actual.selected_config == -1,
                                          "failed selection has no chosen config");
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

static void test_metamorphic_properties(void)
{
    const unsigned int n[3] = { 17, 11, 23 };
    pqc_mask_t valid = PQC_ALL_CONFIGS;
    pqc_mask_t tightened = (pqc_mask_t)(PQC_C2_BIT | PQC_C3_BIT);
    struct pqc_selection a, b, c;

    /* Tightening authorization must not produce an inadmissible choice. */
    a = pqc_select(valid, valid, PQC_B2, 0.0, n);
    b = pqc_select(tightened, tightened, PQC_B2, 0.0, n);

    check(a.status == PQC_STATUS_OK && b.status == PQC_STATUS_OK,
          "metamorphic tightening test has successful selections");
    check((tightened & (pqc_mask_t)(1u << b.selected_config)) != 0,
          "tightened valid set contains selected configuration");

    /* RTT/bandwidth are not selector inputs: identical inputs stay identical. */
    c = pqc_select(valid, valid, PQC_B3, 0.01, n);
    check(c.status == PQC_STATUS_OK &&
          c.selected_config == PQC_C2,
          "B3 selects the minimum synthetic segment-count candidate");

    /* At p=0 B3 must reduce exactly to B2. */
    a = pqc_select(valid, PQC_C1_BIT, PQC_B2, 0.0, n);
    b = pqc_select(valid, PQC_C1_BIT, PQC_B3, 0.0, n);
    check(a.status == b.status &&
          a.selected_config == b.selected_config,
          "B3 at zero loss is identical to B2");

    /* B3 positive-loss tie uses immediate share, then PQ priority. */
    {
        const unsigned int equal_n[3] = { 10, 10, 10 };
        a = pqc_select(valid, PQC_C1_BIT, PQC_B3, 0.01, equal_n);
        check(a.status == PQC_STATUS_OK &&
              a.selected_config == PQC_C1,
              "B3 equal-n tie prefers immediate share");
    }

    /* Empty admissible set fails closed. */
    a = pqc_select(0, 0, PQC_B2, 0.0, n);
    check(a.status == PQC_STATUS_EMPTY_VALID_SET &&
          a.selected_config == -1,
          "empty valid set fails closed");
}

static void test_invalid_selection_inputs(void)
{
    const unsigned int n[3] = { 1, 2, 3 };

    check(pqc_select(PQC_ALL_CONFIGS, 0x80, PQC_B2, 0.0, n).status
          == PQC_STATUS_INVALID_ARGUMENT,
          "unknown immediate-mask bits rejected");

    check(pqc_select(PQC_C1_BIT, PQC_C2_BIT, PQC_B2, 0.0, n).status
          == PQC_STATUS_INVALID_ARGUMENT,
          "immediate share outside valid set rejected");

    check(pqc_select(PQC_ALL_CONFIGS, 0, PQC_B2, -0.1, n).status
          == PQC_STATUS_INVALID_ARGUMENT,
          "negative loss probability rejected");

    check(pqc_select(PQC_ALL_CONFIGS, 0, PQC_B2, 1.0, n).status
          == PQC_STATUS_INVALID_ARGUMENT,
          "loss probability equal to one rejected");

    check(pqc_select(PQC_ALL_CONFIGS, 0, PQC_B2, 1.01, n).status
          == PQC_STATUS_INVALID_ARGUMENT,
          "loss probability greater than one rejected");

    check(pqc_select(PQC_ALL_CONFIGS, 0, PQC_B2, NAN, n).status
          == PQC_STATUS_INVALID_ARGUMENT,
          "NaN loss probability rejected");

    check(pqc_select(PQC_ALL_CONFIGS, 0, PQC_B2, INFINITY, n).status
          == PQC_STATUS_INVALID_ARGUMENT,
          "infinite loss probability rejected");

    {
        struct pqc_selection near_one =
            pqc_select(PQC_ALL_CONFIGS, 0, PQC_B3,
                       nextafter(1.0, 0.0), n);
        check(near_one.status == PQC_STATUS_OK &&
              near_one.selected_config == PQC_C1,
              "loss probability immediately below one accepted");
    }

    check(pqc_select(PQC_ALL_CONFIGS, 0, PQC_B3, 0.01, NULL).status
          == PQC_STATUS_INVALID_ARGUMENT,
          "missing B3 segment-count table rejected");

    {
        const unsigned int invalid_n[3] = { 1, 0, 3 };
        check(pqc_select(PQC_ALL_CONFIGS, 0, PQC_B3, 0.01,
                         invalid_n).status == PQC_STATUS_INVALID_ARGUMENT,
              "zero segment count for valid candidate rejected");
    }
}


static void test_b3_measured_calibration_vector(void)
{
    /* Ratified T-10 result: C1=4, C2=5, C3=5. */
    const unsigned int measured_n[3] = { 4, 5, 5 };
    struct pqc_selection result;

    result = pqc_select(PQC_ALL_CONFIGS, PQC_C3_BIT,
                        PQC_B3, 0.01, measured_n);
    check(result.status == PQC_STATUS_OK &&
          result.selected_config == PQC_C1,
          "measured B3 vector: lower n(C1) beats immediate C3");

    result = pqc_select((pqc_mask_t)(PQC_C2_BIT | PQC_C3_BIT),
                        PQC_C2_BIT, PQC_B3, 0.01, measured_n);
    check(result.status == PQC_STATUS_OK &&
          result.selected_config == PQC_C2,
          "measured B3 vector: C2/C3 exposure tie prefers immediate C2");

    result = pqc_select((pqc_mask_t)(PQC_C2_BIT | PQC_C3_BIT),
                        0, PQC_B3, 0.01, measured_n);
    check(result.status == PQC_STATUS_OK &&
          result.selected_config == PQC_C3,
          "measured B3 vector: C2/C3 tie without immediate share prefers C3");

    result = pqc_select(PQC_ALL_CONFIGS, PQC_C3_BIT,
                        PQC_B3, 0.0, NULL);
    check(result.status == PQC_STATUS_OK &&
          result.selected_config == PQC_C3,
          "measured B3 vector: zero loss remains identical to B2");
}

int main(void)
{
    test_authorization();
    test_selection_exhaustive();
    test_metamorphic_properties();
    test_b3_measured_calibration_vector();
    test_invalid_selection_inputs();

    printf("E0A_CHECKS=%lu\n", checks);
    printf("E0A_FAILURES=%lu\n", failures);

    if (failures != 0) {
        printf("E0A_RESULT=FAIL\n");
        return EXIT_FAILURE;
    }

    printf("E0A_RESULT=PASS\n");
    return EXIT_SUCCESS;
}
