/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (C) 2026 midair <midair@localhost> */
/** @file
 * @brief Web hardening Group
 *
 * Group epilogue. Each test stops its own services.
 *
 * @author midair <midair@localhost>
 */

#define TE_TEST_NAME    "webhard/epilogue"

#include "te_config.h"
#include "tapi_test.h"

int
main(int argc, char **argv)
{
    TEST_START;

    TEST_STEP("Finalize the web hardening group");

    TEST_SUCCESS;

cleanup:

    TEST_END;
}
