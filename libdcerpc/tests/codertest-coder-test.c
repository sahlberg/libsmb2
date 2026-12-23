/* -*-  mode:c; tab-width:8; c-basic-offset:8; indent-tabs-mode:nil;  -*- */
/*
   Copyright (C) 2026 by Ronnie Sahlberg <ronniesahlberg@gmail.com>

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/

/*
 * Coder tests for NDR layouts that the real interfaces do not exercise,
 * using the test-only interface in codertest.idl. See coder-test.h for
 * the tests run per case.
 *
 * The known-good NDR here is derived from the NDR rules ([C706] 14,
 * [MS-RPCE] 2.2.5), not captured from a server: nothing implements this
 * interface. Every flavor, NDR64 big-endian included, has a known-good
 * stub.
 */

#include <errno.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>


#include <dcerpc/dcerpc.h>
#include <dcerpc/dcerpc-dtyp.h>

#include "codertest_coder.h"
#include "coder-test.h"

/*
 * EmbeddedTail: TAIL_OUTER { TAIL_INNER { hyper Big; uint8 Small; } Inner;
 *                            uint8 After; }
 * Big = 0x0102030405060708, Small = 0x11, After = 0x22.
 *
 * Both structures are 8-aligned (Big). NDR32 does not pad structures at
 * the end, so After follows Small at offset 9. NDR64 pads TAIL_INNER to a
 * multiple of 8 (16 bytes), putting After at offset 16, and pads
 * TAIL_OUTER to 24 bytes.
 */
static const uint8_t embedded_tail_ndr32_le[] = {
        0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
        0x11, 0x22,
};
static const uint8_t embedded_tail_ndr32_be[] = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x11, 0x22,
};
static const uint8_t embedded_tail_ndr64_le[] = {
        0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
        0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x22, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};
static const uint8_t embedded_tail_ndr64_be[] = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x22, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};

/*
 * EmbeddedHead: HEAD_OUTER { uint8 Before; HEAD_INNER { uint16 Short;
 *                            uint32 Long; } Inner; }
 * Before = 0x33, Short = 0x4455, Long = 0x66778899.
 *
 * HEAD_INNER is 4-aligned (Long), so it starts at offset 4 although its
 * first member is a uint16: Short at 4, Long at 8. 12 bytes is a multiple
 * of 4, so NDR64 adds no padding and both transfer syntaxes agree.
 */
/*
 * XDR: no alignment beyond 4, and Small and After are each a 4-byte
 * unsigned int.
 */
static const uint8_t embedded_tail_xdr[] = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x00, 0x00, 0x00, 0x11, 0x00, 0x00, 0x00, 0x22,
};

static const uint8_t embedded_head_le[] = {
        0x33, 0x00, 0x00, 0x00, 0x55, 0x44, 0x00, 0x00,
        0x99, 0x88, 0x77, 0x66,
};
static const uint8_t embedded_head_be[] = {
        0x33, 0x00, 0x00, 0x00, 0x44, 0x55, 0x00, 0x00,
        0x66, 0x77, 0x88, 0x99,
};

/* Known-good YAML */
static const uint8_t embedded_head_xdr[] = {
        0x00, 0x00, 0x00, 0x33, 0x00, 0x00, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99,
};

static const char embedded_tail_yaml[] =
        "EmbeddedTail: Request\n"
        "  Outer: \n"
        "    Inner: \n"
        "      Big: 72623859790382856\n"
        "      Small: 17\n"
        "    After: 34\n";

static const char embedded_head_yaml[] =
        "EmbeddedHead: Request\n"
        "  Outer: \n"
        "    Before: 51\n"
        "    Inner: \n"
        "      Short: 17493\n"
        "      Long: 1719109785\n";

#define BLOB(b) { b, sizeof(b) }

/*
 * UnionArm: ARM_LEVEL Level; [switch_is(Level)] ARM_UNION Union;
 * uint16 After. ARM_UNION has a 2-aligned arm (SMALL_ARM { uint16 Short; })
 * and an 8-aligned one (WIDE_ARM { hyper Big; }).
 *
 * NDR32: Level and the discriminant are 16 bits; the arm is aligned to its
 * own alignment ([C706] 14.3.2), so Short follows the discriminant at
 * offset 4, while Big is at offset 8. NDR64: Level and the discriminant
 * are 32 bits; the union and its arm are 8-aligned (the largest arm,
 * [MS-RPCE] 2.2.5.3.4.4), so the discriminant is at 8 and either arm at
 * 16. Neither pads the union at the end.
 *
 * Small: Short = 0x1122, After = 0x3344.
 * Wide: Big = 0x0102030405060708, After = 0x3344.
 */
static const uint8_t union_arm_small_ndr32_le[] = {
        0x01, 0x00, 0x01, 0x00, 0x22, 0x11, 0x44, 0x33,
};
static const uint8_t union_arm_small_ndr32_be[] = {
        0x00, 0x01, 0x00, 0x01, 0x11, 0x22, 0x33, 0x44,
};
static const uint8_t union_arm_small_ndr64_le[] = {
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x22, 0x11, 0x44, 0x33,
};
static const uint8_t union_arm_small_ndr64_be[] = {
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x11, 0x22, 0x33, 0x44,
};
static const uint8_t union_arm_wide_ndr32_le[] = {
        0x02, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
        0x44, 0x33,
};
static const uint8_t union_arm_wide_ndr32_be[] = {
        0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x33, 0x44,
};
static const uint8_t union_arm_wide_ndr64_le[] = {
        0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
        0x44, 0x33,
};
static const uint8_t union_arm_wide_ndr64_be[] = {
        0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x33, 0x44,
};

/* XDR: the enum and the 16-bit fields are 4 bytes, the union is its arm */
static const uint8_t union_arm_small_xdr[] = {
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x11, 0x22,
        0x00, 0x00, 0x33, 0x44,
};
static const uint8_t union_arm_wide_xdr[] = {
        0x00, 0x00, 0x00, 0x02, 0x01, 0x02, 0x03, 0x04,
        0x05, 0x06, 0x07, 0x08, 0x00, 0x00, 0x33, 0x44,
};

static const char union_arm_small_yaml[] =
        "UnionArm: Request\n"
        "  Level: ArmSmall\n"
        "  Union:\n"
        "    Small: \n"
        "      Short: 4386\n"
        "  After: 13124\n";
static const char union_arm_wide_yaml[] =
        "UnionArm: Request\n"
        "  Level: ArmWide\n"
        "  Union:\n"
        "    Wide: \n"
        "      Big: 72623859790382856\n"
        "  After: 13124\n";

/*
 * FixedBytes: FIXED_BYTES { uint8 Before; uint8 Data[8]; uint32 After; }
 * Before = 0x11, Data = 01..08, After = 0x22334455.
 *
 * Data has no count and is 1-aligned, so it is at offset 1; After is
 * padded to offset 12. The structure is 4-aligned and 16 bytes, so NDR64
 * adds no padding.
 */
static const uint8_t fixed_bytes_le[] = {
        0x11, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x00, 0x00, 0x00, 0x55, 0x44, 0x33, 0x22,
};
static const uint8_t fixed_bytes_be[] = {
        0x11, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x00, 0x00, 0x00, 0x22, 0x33, 0x44, 0x55,
};

/* XDR: Data is fixed-length opaque, no padding as 8 is a multiple of 4 */
static const uint8_t fixed_bytes_xdr[] = {
        0x00, 0x00, 0x00, 0x11, 0x01, 0x02, 0x03, 0x04,
        0x05, 0x06, 0x07, 0x08, 0x22, 0x33, 0x44, 0x55,
};

static const char fixed_bytes_yaml[] =
        "FixedBytes: Request\n"
        "  Fixed: \n"
        "    Before: 17\n"
        "    Data: 0102030405060708\n"
        "    After: 573785173\n";

/*
 * codertest2.FixedBytes: FIXED_BYTES { uint32 Value; uint16 After; },
 * Value = 0x11223344, After = 0x5566. NDR64 pads the structure to its
 * alignment, 4. XDR: After is a 4-byte unsigned int.
 */
static const uint8_t fixed2_ndr32_le[] = {
        0x44, 0x33, 0x22, 0x11, 0x66, 0x55,
};
static const uint8_t fixed2_ndr32_be[] = {
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
};
static const uint8_t fixed2_ndr64_le[] = {
        0x44, 0x33, 0x22, 0x11, 0x66, 0x55, 0x00, 0x00,
};
static const uint8_t fixed2_ndr64_be[] = {
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x00, 0x00,
};
static const uint8_t fixed2_xdr[] = {
        0x11, 0x22, 0x33, 0x44, 0x00, 0x00, 0x55, 0x66,
};

static const char fixed2_yaml[] =
        "codertest2.FixedBytes: Request\n"
        "  Fixed: \n"
        "    Value: 287454020\n"
        "    After: 21862\n";

/*
 * RefBytes: REF_BYTES { uint32 Length; [ref,size_is(Length)] uint8 *Body;
 *                       uint32 After; }
 * Length = 3, Body = 11 22 33, After = 0x44556677; and Length = 0 with
 * no Body.
 *
 * The embedded [ref] pointer is a referent id (RPTR, the low 32 bits in
 * NDR32) in place; max_count and the bytes are deferred to after the
 * structure. NDR64: Body is 8-aligned, so Length is padded to 8, and the
 * structure is padded to 24 before the deferred max_count.
 */
static const uint8_t ref_bytes_ndr32_le[] = {
        0x03, 0x00, 0x00, 0x00, 0x52, 0x70, 0x74, 0x72,
        0x77, 0x66, 0x55, 0x44, 0x03, 0x00, 0x00, 0x00,
        0x11, 0x22, 0x33,
};
static const uint8_t ref_bytes_ndr32_be[] = {
        0x00, 0x00, 0x00, 0x03, 0x72, 0x74, 0x70, 0x52,
        0x44, 0x55, 0x66, 0x77, 0x00, 0x00, 0x00, 0x03,
        0x11, 0x22, 0x33,
};
static const uint8_t ref_bytes_ndr64_le[] = {
        0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x52, 0x70, 0x74, 0x72, 0x72, 0x74, 0x70, 0x52,
        0x77, 0x66, 0x55, 0x44, 0x00, 0x00, 0x00, 0x00,
        0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x11, 0x22, 0x33,
};
static const uint8_t ref_bytes_ndr64_be[] = {
        0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00,
        0x52, 0x70, 0x74, 0x72, 0x72, 0x74, 0x70, 0x52,
        0x44, 0x55, 0x66, 0x77, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03,
        0x11, 0x22, 0x33,
};
static const uint8_t ref_bytes_empty_ndr32_le[] = {
        0x00, 0x00, 0x00, 0x00, 0x52, 0x70, 0x74, 0x72,
        0x77, 0x66, 0x55, 0x44, 0x00, 0x00, 0x00, 0x00,
};
static const uint8_t ref_bytes_empty_ndr32_be[] = {
        0x00, 0x00, 0x00, 0x00, 0x72, 0x74, 0x70, 0x52,
        0x44, 0x55, 0x66, 0x77, 0x00, 0x00, 0x00, 0x00,
};
static const uint8_t ref_bytes_empty_ndr64_le[] = {
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x52, 0x70, 0x74, 0x72, 0x72, 0x74, 0x70, 0x52,
        0x77, 0x66, 0x55, 0x44, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};
static const uint8_t ref_bytes_empty_ndr64_be[] = {
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x52, 0x70, 0x74, 0x72, 0x72, 0x74, 0x70, 0x52,
        0x44, 0x55, 0x66, 0x77, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};

/* XDR: the [ref] pointer codes nothing, Body is in place, padded to 4 */
static const uint8_t ref_bytes_xdr[] = {
        0x00, 0x00, 0x00, 0x03, 0x11, 0x22, 0x33, 0x00,
        0x44, 0x55, 0x66, 0x77,
};
static const uint8_t ref_bytes_empty_xdr[] = {
        0x00, 0x00, 0x00, 0x00, 0x44, 0x55, 0x66, 0x77,
};

static const char ref_bytes_yaml[] =
        "RefBytes: Request\n"
        "  Ref: \n"
        "    Length: 3\n"
        "    Body:\n"
        "      - 17\n"
        "      - 34\n"
        "      - 51\n"
        "    After: 1146447479\n";
static const char ref_bytes_empty_yaml[] =
        "RefBytes: Request\n"
        "  Ref: \n"
        "    Length: 0\n"
        "    Body:\n"
        "    After: 1146447479\n";

/*
 * EmptyArm: ARM_LEVEL Level; [switch_is(Level)] EMPTY_ARM_UNION Union;
 * uint16 After, where ArmSmall is an empty arm and ArmWide is UnionArm's
 * WIDE_ARM. Level = ArmSmall, After = 0x3344.
 *
 * NDR32: nothing follows the 16-bit discriminant, so After is at 4.
 * NDR64: the arm is aligned to the largest arm (8) even when it is
 * empty, so After is at 16. ArmWide is coded as in UnionArm.
 */
static const uint8_t empty_arm_ndr32_le[] = {
        0x01, 0x00, 0x01, 0x00, 0x44, 0x33,
};
static const uint8_t empty_arm_ndr32_be[] = {
        0x00, 0x01, 0x00, 0x01, 0x33, 0x44,
};
static const uint8_t empty_arm_ndr64_le[] = {
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x44, 0x33,
};
static const uint8_t empty_arm_ndr64_be[] = {
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x33, 0x44,
};

/* XDR: the empty arm codes nothing */
static const uint8_t empty_arm_xdr[] = {
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x33, 0x44,
};

static const char empty_arm_yaml[] =
        "EmptyArm: Request\n"
        "  Level: ArmSmall\n"
        "  Union:\n"
        "  After: 13124\n";
static const char empty_arm_wide_yaml[] =
        "EmptyArm: Request\n"
        "  Level: ArmWide\n"
        "  Union:\n"
        "    Wide: \n"
        "      Big: 72623859790382856\n"
        "  After: 13124\n";

/*
 * UnnamedArm and NamedArm: ARM_LEVEL Level; EMPTY_ARM_UNION, unnamed or
 * as Union; uint16 After. Level = ArmWide, Big = 0x0102030405060708 or
 * Level = ArmSmall (empty), After = 0x3344. The same NDR and XDR for
 * both: an embedded union codes its discriminant after Level, then the
 * arm as in EmptyArm. NDR64 pads the structure to 8.
 */
static const uint8_t embedded_arm_ndr32_le[] = {
        0x02, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
        0x44, 0x33,
};
static const uint8_t embedded_arm_ndr32_be[] = {
        0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x33, 0x44,
};
static const uint8_t embedded_arm_ndr64_le[] = {
        0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
        0x44, 0x33, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};
static const uint8_t embedded_arm_ndr64_be[] = {
        0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x33, 0x44, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};
static const uint8_t embedded_arm_xdr[] = {
        0x00, 0x00, 0x00, 0x02, 0x01, 0x02, 0x03, 0x04,
        0x05, 0x06, 0x07, 0x08, 0x00, 0x00, 0x33, 0x44,
};
static const uint8_t embedded_empty_ndr32_le[] = {
        0x01, 0x00, 0x01, 0x00, 0x44, 0x33,
};
static const uint8_t embedded_empty_ndr32_be[] = {
        0x00, 0x01, 0x00, 0x01, 0x33, 0x44,
};
static const uint8_t embedded_empty_ndr64_le[] = {
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x44, 0x33, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};
static const uint8_t embedded_empty_ndr64_be[] = {
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x33, 0x44, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};
static const uint8_t embedded_empty_xdr[] = {
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x33, 0x44,
};

static const char unnamed_arm_yaml[] =
        "UnnamedArm: Request\n"
        "  Arm: \n"
        "    Level: ArmWide\n"
        "    Wide: \n"
        "      Big: 72623859790382856\n"
        "    After: 13124\n";
static const char unnamed_empty_yaml[] =
        "UnnamedArm: Request\n"
        "  Arm: \n"
        "    Level: ArmSmall\n"
        "    After: 13124\n";
static const char named_arm_yaml[] =
        "NamedArm: Request\n"
        "  Arm: \n"
        "    Level: ArmWide\n"
        "    Union:\n"
        "      Wide: \n"
        "        Big: 72623859790382856\n"
        "    After: 13124\n";
static const char named_empty_yaml[] =
        "NamedArm: Request\n"
        "  Arm: \n"
        "    Level: ArmSmall\n"
        "    Union:\n"
        "    After: 13124\n";

/*
 * OptionalValue: OPTIONAL_VALUE { [unique] uint32 *Value; uint32 After; }
 * Value = 0x11223344, After = 0x55667788; and Value NULL.
 *
 * NDR: a referent id in place, Value deferred to after the structure.
 * NDR64: the structure is 8-aligned (the pointer), so it is padded from
 * 12 to 16 before Value. XDR: optional-data, a boolean and then Value.
 */
static const uint8_t optional_value_ndr32_le[] = {
        0x55, 0x70, 0x74, 0x72, 0x88, 0x77, 0x66, 0x55,
        0x44, 0x33, 0x22, 0x11,
};
static const uint8_t optional_value_ndr32_be[] = {
        0x72, 0x74, 0x70, 0x55, 0x55, 0x66, 0x77, 0x88,
        0x11, 0x22, 0x33, 0x44,
};
static const uint8_t optional_value_ndr64_le[] = {
        0x55, 0x70, 0x74, 0x72, 0x72, 0x74, 0x70, 0x55,
        0x88, 0x77, 0x66, 0x55, 0x00, 0x00, 0x00, 0x00,
        0x44, 0x33, 0x22, 0x11,
};
static const uint8_t optional_value_ndr64_be[] = {
        0x55, 0x70, 0x74, 0x72, 0x72, 0x74, 0x70, 0x55,
        0x55, 0x66, 0x77, 0x88, 0x00, 0x00, 0x00, 0x00,
        0x11, 0x22, 0x33, 0x44,
};
static const uint8_t optional_value_xdr[] = {
        0x00, 0x00, 0x00, 0x01, 0x11, 0x22, 0x33, 0x44,
        0x55, 0x66, 0x77, 0x88,
};
static const uint8_t optional_null_ndr32_le[] = {
        0x00, 0x00, 0x00, 0x00, 0x88, 0x77, 0x66, 0x55,
};
static const uint8_t optional_null_ndr32_be[] = {
        0x00, 0x00, 0x00, 0x00, 0x55, 0x66, 0x77, 0x88,
};
static const uint8_t optional_null_ndr64_le[] = {
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x88, 0x77, 0x66, 0x55, 0x00, 0x00, 0x00, 0x00,
};
static const uint8_t optional_null_ndr64_be[] = {
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x55, 0x66, 0x77, 0x88, 0x00, 0x00, 0x00, 0x00,
};
static const uint8_t optional_null_xdr[] = {
        0x00, 0x00, 0x00, 0x00, 0x55, 0x66, 0x77, 0x88,
};

static const char optional_value_yaml[] =
        "OptionalValue: Request\n"
        "  Opt: \n"
        "    Value: 287454020\n"
        "    After: 1432778632\n";
static const char optional_null_yaml[] =
        "OptionalValue: Request\n"
        "  Opt: \n"
        "    After: 1432778632\n";

/*
 * StringParam: Name = "abc", After = 0x11223344.
 *
 * NDR: max_count, offset and actual_count (8 bytes each in NDR64), then
 * the UTF-16 units with the NUL. XDR: the length and the bytes, padded
 * to 4, without a NUL.
 */
static const uint8_t string_param_ndr32_le[] = {
        0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x04, 0x00, 0x00, 0x00, 0x61, 0x00, 0x62, 0x00,
        0x63, 0x00, 0x00, 0x00, 0x44, 0x33, 0x22, 0x11,
};
static const uint8_t string_param_ndr32_be[] = {
        0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x04, 0x00, 0x61, 0x00, 0x62,
        0x00, 0x63, 0x00, 0x00, 0x11, 0x22, 0x33, 0x44,
};
static const uint8_t string_param_ndr64_le[] = {
        0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x61, 0x00, 0x62, 0x00, 0x63, 0x00, 0x00, 0x00,
        0x44, 0x33, 0x22, 0x11,
};
static const uint8_t string_param_ndr64_be[] = {
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04,
        0x00, 0x61, 0x00, 0x62, 0x00, 0x63, 0x00, 0x00,
        0x11, 0x22, 0x33, 0x44,
};
static const uint8_t string_param_xdr[] = {
        0x00, 0x00, 0x00, 0x03, 0x61, 0x62, 0x63, 0x00,
        0x11, 0x22, 0x33, 0x44,
};

static const char string_param_yaml[] =
        "StringParam: Request\n"
        "  Name: abc\n"
        "  After: 287454020\n";

/*
 * RefString: REF_STRING { [ref,string] uint16 *Name; uint32 After; }
 * Name = "ab", After = 0x11223344.
 *
 * NDR: the referent id (RPTR) in place, then After, then the deferred
 * string: max_count, offset and actual_count, and the UTF-16 units with
 * the NUL. NDR64: the structure is padded to 16. XDR: the string in
 * place, padded to 4.
 */
static const uint8_t ref_string_ndr32_le[] = {
        0x52, 0x70, 0x74, 0x72, 0x44, 0x33, 0x22, 0x11,
        0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x03, 0x00, 0x00, 0x00, 0x61, 0x00, 0x62, 0x00,
        0x00, 0x00,
};
static const uint8_t ref_string_ndr32_be[] = {
        0x72, 0x74, 0x70, 0x52, 0x11, 0x22, 0x33, 0x44,
        0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x03, 0x00, 0x61, 0x00, 0x62,
        0x00, 0x00,
};
static const uint8_t ref_string_ndr64_le[] = {
        0x52, 0x70, 0x74, 0x72, 0x72, 0x74, 0x70, 0x52,
        0x44, 0x33, 0x22, 0x11, 0x00, 0x00, 0x00, 0x00,
        0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x61, 0x00, 0x62, 0x00, 0x00, 0x00,
};
static const uint8_t ref_string_ndr64_be[] = {
        0x52, 0x70, 0x74, 0x72, 0x72, 0x74, 0x70, 0x52,
        0x11, 0x22, 0x33, 0x44, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03,
        0x00, 0x61, 0x00, 0x62, 0x00, 0x00,
};
static const uint8_t ref_string_xdr[] = {
        0x00, 0x00, 0x00, 0x02, 0x61, 0x62, 0x00, 0x00,
        0x11, 0x22, 0x33, 0x44,
};

static const char ref_string_yaml[] =
        "RefString: Request\n"
        "  Ref: \n"
        "    Name: ab\n"
        "    After: 287454020\n";

/*
 * ListNodes reply: [out,ref] LIST_NODE **List, a list of Value 0x11 and
 * Value 0x22; and an empty list.
 *
 * NDR: the outer [ref] pointer is not on the wire. The referent id of
 * List, the first node, whose Next is deferred after it, then the second
 * node with a NULL Next. NDR64: a node is 16 bytes, Value padded to 8.
 * XDR: optional-data, a boolean before each node.
 */
static const uint8_t list_nodes_ndr32_le[] = {
        0x55, 0x70, 0x74, 0x72, 0x11, 0x00, 0x00, 0x00,
        0x55, 0x70, 0x74, 0x72, 0x22, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
};
static const uint8_t list_nodes_ndr32_be[] = {
        0x72, 0x74, 0x70, 0x55, 0x00, 0x00, 0x00, 0x11,
        0x72, 0x74, 0x70, 0x55, 0x00, 0x00, 0x00, 0x22,
        0x00, 0x00, 0x00, 0x00,
};
static const uint8_t list_nodes_ndr64_le[] = {
        0x55, 0x70, 0x74, 0x72, 0x72, 0x74, 0x70, 0x55,
        0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x55, 0x70, 0x74, 0x72, 0x72, 0x74, 0x70, 0x55,
        0x22, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};
static const uint8_t list_nodes_ndr64_be[] = {
        0x55, 0x70, 0x74, 0x72, 0x72, 0x74, 0x70, 0x55,
        0x00, 0x00, 0x00, 0x11, 0x00, 0x00, 0x00, 0x00,
        0x55, 0x70, 0x74, 0x72, 0x72, 0x74, 0x70, 0x55,
        0x00, 0x00, 0x00, 0x22, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};
static const uint8_t list_nodes_xdr[] = {
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x11,
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x22,
        0x00, 0x00, 0x00, 0x00,
};
static const uint8_t list_empty_ndr32[] = {
        0x00, 0x00, 0x00, 0x00,
};
static const uint8_t list_empty_ndr64[] = {
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};
static struct codertest_ListNodes_req list_nodes_req;

static const char list_nodes_yaml[] =
        "ListNodes: Response\n"
        "  List: \n"
        "    Value: 17\n"
        "    Next: \n"
        "      Value: 34\n";
static const char list_empty_yaml[] =
        "ListNodes: Response\n";

/*
 * NoParams: no parameters and a void return, so the request and the
 * reply have an empty stub. A one-byte array gives the empty blob a
 * non-NULL pointer.
 */
static const uint8_t no_params_ndr[1];
static struct codertest_NoParams_req no_params_req;

static const char no_params_req_yaml[] =
        "NoParams: Request\n";
static const char no_params_rep_yaml[] =
        "NoParams: Response\n";

static const struct test_case test_cases[] = {
        { "EmbeddedTail request: NDR64 trailing padding of an embedded structure",
          "EmbeddedTail",
          codertest_EmbeddedTail_req_coder,
          sizeof(struct codertest_EmbeddedTail_req),
          NULL, embedded_tail_yaml,
          { BLOB(embedded_tail_ndr32_le), BLOB(embedded_tail_ndr32_be),
            BLOB(embedded_tail_ndr64_le), BLOB(embedded_tail_ndr64_be),
            BLOB(embedded_tail_xdr) },
          0, NULL },
        { "EmbeddedHead request: start alignment of an embedded structure",
          "EmbeddedHead",
          codertest_EmbeddedHead_req_coder,
          sizeof(struct codertest_EmbeddedHead_req),
          NULL, embedded_head_yaml,
          { BLOB(embedded_head_le), BLOB(embedded_head_be),
            BLOB(embedded_head_le), BLOB(embedded_head_be),
            BLOB(embedded_head_xdr) },
          0, NULL },
        { "UnionArm request, 2-aligned arm: NDR32 aligns the arm to itself",
          "UnionArm",
          codertest_UnionArm_req_coder,
          sizeof(struct codertest_UnionArm_req),
          NULL, union_arm_small_yaml,
          { BLOB(union_arm_small_ndr32_le), BLOB(union_arm_small_ndr32_be),
            BLOB(union_arm_small_ndr64_le), BLOB(union_arm_small_ndr64_be),
            BLOB(union_arm_small_xdr) },
          0, NULL },
        { "UnionArm request, 8-aligned arm",
          "UnionArm",
          codertest_UnionArm_req_coder,
          sizeof(struct codertest_UnionArm_req),
          NULL, union_arm_wide_yaml,
          { BLOB(union_arm_wide_ndr32_le), BLOB(union_arm_wide_ndr32_be),
            BLOB(union_arm_wide_ndr64_le), BLOB(union_arm_wide_ndr64_be),
            BLOB(union_arm_wide_xdr) },
          0, NULL },
        { "FixedBytes request: a fixed-size byte array",
          "FixedBytes",
          codertest_FixedBytes_req_coder,
          sizeof(struct codertest_FixedBytes_req),
          NULL, fixed_bytes_yaml,
          { BLOB(fixed_bytes_le), BLOB(fixed_bytes_be),
            BLOB(fixed_bytes_le), BLOB(fixed_bytes_be),
            BLOB(fixed_bytes_xdr) },
          0, NULL },
        { "codertest2.FixedBytes request: a second interface in the IDL",
          "codertest2.FixedBytes",
          codertest2_FixedBytes_req_coder,
          sizeof(struct codertest2_FixedBytes_req),
          NULL, fixed2_yaml,
          { BLOB(fixed2_ndr32_le), BLOB(fixed2_ndr32_be),
            BLOB(fixed2_ndr64_le), BLOB(fixed2_ndr64_be),
            BLOB(fixed2_xdr) },
          0, NULL },
        { "RefBytes request: an embedded [ref] pointer to a byte array",
          "RefBytes",
          codertest_RefBytes_req_coder,
          sizeof(struct codertest_RefBytes_req),
          NULL, ref_bytes_yaml,
          { BLOB(ref_bytes_ndr32_le), BLOB(ref_bytes_ndr32_be),
            BLOB(ref_bytes_ndr64_le), BLOB(ref_bytes_ndr64_be),
            BLOB(ref_bytes_xdr) },
          0, NULL },
        { "RefBytes request: an embedded [ref] pointer to an empty byte array",
          "RefBytes",
          codertest_RefBytes_req_coder,
          sizeof(struct codertest_RefBytes_req),
          NULL, ref_bytes_empty_yaml,
          { BLOB(ref_bytes_empty_ndr32_le), BLOB(ref_bytes_empty_ndr32_be),
            BLOB(ref_bytes_empty_ndr64_le), BLOB(ref_bytes_empty_ndr64_be),
            BLOB(ref_bytes_empty_xdr) },
          0, NULL },
        { "EmptyArm request: an empty union arm",
          "EmptyArm",
          codertest_EmptyArm_req_coder,
          sizeof(struct codertest_EmptyArm_req),
          NULL, empty_arm_yaml,
          { BLOB(empty_arm_ndr32_le), BLOB(empty_arm_ndr32_be),
            BLOB(empty_arm_ndr64_le), BLOB(empty_arm_ndr64_be),
            BLOB(empty_arm_xdr) },
          0, NULL },
        { "EmptyArm request: the non-empty arm of a union with an empty one",
          "EmptyArm",
          codertest_EmptyArm_req_coder,
          sizeof(struct codertest_EmptyArm_req),
          NULL, empty_arm_wide_yaml,
          { BLOB(union_arm_wide_ndr32_le), BLOB(union_arm_wide_ndr32_be),
            BLOB(union_arm_wide_ndr64_le), BLOB(union_arm_wide_ndr64_be),
            BLOB(union_arm_wide_xdr) },
          0, NULL },
        { "OptionalValue request: an embedded [unique] pointer",
          "OptionalValue",
          codertest_OptionalValue_req_coder,
          sizeof(struct codertest_OptionalValue_req),
          NULL, optional_value_yaml,
          { BLOB(optional_value_ndr32_le), BLOB(optional_value_ndr32_be),
            BLOB(optional_value_ndr64_le), BLOB(optional_value_ndr64_be),
            BLOB(optional_value_xdr) },
          0, NULL },
        { "OptionalValue request: an embedded NULL [unique] pointer",
          "OptionalValue",
          codertest_OptionalValue_req_coder,
          sizeof(struct codertest_OptionalValue_req),
          NULL, optional_null_yaml,
          { BLOB(optional_null_ndr32_le), BLOB(optional_null_ndr32_be),
            BLOB(optional_null_ndr64_le), BLOB(optional_null_ndr64_be),
            BLOB(optional_null_xdr) },
          0, NULL },
        { "StringParam request: a [string] parameter",
          "StringParam",
          codertest_StringParam_req_coder,
          sizeof(struct codertest_StringParam_req),
          NULL, string_param_yaml,
          { BLOB(string_param_ndr32_le), BLOB(string_param_ndr32_be),
            BLOB(string_param_ndr64_le), BLOB(string_param_ndr64_be),
            BLOB(string_param_xdr) },
          0, NULL },
        { "RefString request: an embedded [ref] string",
          "RefString",
          codertest_RefString_req_coder,
          sizeof(struct codertest_RefString_req),
          NULL, ref_string_yaml,
          { BLOB(ref_string_ndr32_le), BLOB(ref_string_ndr32_be),
            BLOB(ref_string_ndr64_le), BLOB(ref_string_ndr64_be),
            BLOB(ref_string_xdr) },
          0, NULL },
        { "ListNodes reply: a linked list",
          "ListNodes",
          codertest_ListNodes_rep_coder,
          sizeof(struct codertest_ListNodes_rep),
          &list_nodes_req, list_nodes_yaml,
          { BLOB(list_nodes_ndr32_le), BLOB(list_nodes_ndr32_be),
            BLOB(list_nodes_ndr64_le), BLOB(list_nodes_ndr64_be),
            BLOB(list_nodes_xdr) },
          0, NULL },
        { "ListNodes reply: an empty linked list",
          "ListNodes",
          codertest_ListNodes_rep_coder,
          sizeof(struct codertest_ListNodes_rep),
          &list_nodes_req, list_empty_yaml,
          { BLOB(list_empty_ndr32), BLOB(list_empty_ndr32),
            BLOB(list_empty_ndr64), BLOB(list_empty_ndr64),
            BLOB(list_empty_ndr32) },
          0, NULL },
        { "UnnamedArm request: an unnamed union",
          "UnnamedArm",
          codertest_UnnamedArm_req_coder,
          sizeof(struct codertest_UnnamedArm_req),
          NULL, unnamed_arm_yaml,
          { BLOB(embedded_arm_ndr32_le), BLOB(embedded_arm_ndr32_be),
            BLOB(embedded_arm_ndr64_le), BLOB(embedded_arm_ndr64_be),
            BLOB(embedded_arm_xdr) },
          0, NULL },
        { "UnnamedArm request: an unnamed union, empty arm",
          "UnnamedArm",
          codertest_UnnamedArm_req_coder,
          sizeof(struct codertest_UnnamedArm_req),
          NULL, unnamed_empty_yaml,
          { BLOB(embedded_empty_ndr32_le), BLOB(embedded_empty_ndr32_be),
            BLOB(embedded_empty_ndr64_le), BLOB(embedded_empty_ndr64_be),
            BLOB(embedded_empty_xdr) },
          0, NULL },
        { "NamedArm request: an embedded union",
          "NamedArm",
          codertest_NamedArm_req_coder,
          sizeof(struct codertest_NamedArm_req),
          NULL, named_arm_yaml,
          { BLOB(embedded_arm_ndr32_le), BLOB(embedded_arm_ndr32_be),
            BLOB(embedded_arm_ndr64_le), BLOB(embedded_arm_ndr64_be),
            BLOB(embedded_arm_xdr) },
          0, NULL },
        { "NamedArm request: an embedded union, empty arm",
          "NamedArm",
          codertest_NamedArm_req_coder,
          sizeof(struct codertest_NamedArm_req),
          NULL, named_empty_yaml,
          { BLOB(embedded_empty_ndr32_le), BLOB(embedded_empty_ndr32_be),
            BLOB(embedded_empty_ndr64_le), BLOB(embedded_empty_ndr64_be),
            BLOB(embedded_empty_xdr) },
          0, NULL },
        { "NoParams request: no parameters",
          "NoParams",
          codertest_NoParams_req_coder,
          sizeof(struct codertest_NoParams_req),
          NULL, no_params_req_yaml,
          { { no_params_ndr, 0 }, { no_params_ndr, 0 },
            { no_params_ndr, 0 }, { no_params_ndr, 0 },
            { no_params_ndr, 0 } },
          0, NULL },
        { "NoParams reply: no parameters and no return value",
          "NoParams",
          codertest_NoParams_rep_coder,
          sizeof(struct codertest_NoParams_rep),
          &no_params_req, no_params_rep_yaml,
          { { no_params_ndr, 0 }, { no_params_ndr, 0 },
            { no_params_ndr, 0 }, { no_params_ndr, 0 },
            { no_params_ndr, 0 } },
          0, NULL },
};

/*
 * dcerpc_allocate_pdu() flags: every valid combination gives a PDU, and
 * reserved bits, unknown encodings and NDR flavor bits on a text encoding
 * are rejected.
 */
static int test_pdu_flags(void)
{
        static const uint32_t valid[] = {
                DCERPC_DECODE | ENCODING_NDR,
                DCERPC_ENCODE | ENCODING_NDR | DCERPC_NDR64,
                DCERPC_ENCODE | ENCODING_NDR | DCERPC_BIG_ENDIAN,
                DCERPC_DECODE | ENCODING_NDR | DCERPC_NDR64 |
                        DCERPC_BIG_ENDIAN,
                DCERPC_ENCODE | ENCODING_YAML,
                DCERPC_DECODE | ENCODING_JSON,
                DCERPC_ENCODE | ENCODING_XDR,
        };
        static const uint32_t invalid[] = {
                DCERPC_ENCODE | ENCODING_NDR | 0x00000100U,
                DCERPC_DECODE | ENCODING_NDR | 0x10000000U,
                DCERPC_ENCODE | 4,
                DCERPC_ENCODE | ENCODING_YAML | DCERPC_NDR64,
                DCERPC_DECODE | ENCODING_JSON | DCERPC_BIG_ENDIAN,
                DCERPC_DECODE | ENCODING_XDR | DCERPC_BIG_ENDIAN,
        };
        struct dcerpc_context *dce;
        struct dcerpc_pdu *pdu;
        int failed = 0;
        size_t i;

        printf("dcerpc_allocate_pdu() flags\n");
        dce = dcerpc_create_context(NULL);
        if (dce == NULL) {
                return 1;
        }
        for (i = 0; i < sizeof(valid) / sizeof(valid[0]); i++) {
                pdu = dcerpc_allocate_pdu(dce, valid[i], 16);
                if (pdu == NULL) {
                        printf("  0x%08x: rejected: %s\n", valid[i],
                               dcerpc_get_error(dce));
                        failed = 1;
                        continue;
                }
                dcerpc_free_pdu(dce, pdu);
        }
        for (i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
                pdu = dcerpc_allocate_pdu(dce, invalid[i], 16);
                if (pdu != NULL) {
                        printf("  0x%08x: accepted\n", invalid[i]);
                        dcerpc_free_pdu(dce, pdu);
                        failed = 1;
                }
        }
        printf("  %s\n", failed ? "FAIL" : "PASS");
        dcerpc_destroy_context(dce);
        return failed;
}

/* Encode len bytes of a pattern as a byte array; returns the coder result */
static int encode_bytes(struct dcerpc_context *dce, uint32_t flags,
                        struct dcerpc_iovec *iov, uint32_t len)
{
        struct dcerpc_pdu *pdu;
        struct dcerpc_bytes b;
        uint32_t i;
        int ret;

        b.len = len;
        b.data = malloc(len ? len : 1);
        if (b.data == NULL) {
                return -1;
        }
        for (i = 0; i < len; i++) {
                b.data[i] = (uint8_t)(i * 7);
        }
        pdu = dcerpc_allocate_pdu(dce, DCERPC_ENCODE | flags, 16);
        if (pdu == NULL) {
                free(b.data);
                return -1;
        }
        ret = dcerpc_bytes_coder("Data", dce, pdu, iov, &b);
        dcerpc_free_pdu(dce, pdu);
        free(b.data);
        return ret;
}

/*
 * Growable iovecs: buf == NULL grows (and sets .free = free) up to
 * DCERPC_IOVEC_MAX_SIZE, as does a caller's buffer with .free = free; any
 * other buffer has a fixed size.
 */
static int test_growable_iovec(void)
{
        struct dcerpc_context *dce;
        struct dcerpc_iovec iov = {0};
        uint8_t fixed[16];
        uint32_t i;
        int failed = 0;

        printf("growable struct dcerpc_iovec\n");
        dce = dcerpc_create_context(NULL);
        if (dce == NULL) {
                return 1;
        }

        /* NDR32: max_count, then the bytes; 1 KiB doubled to 4 MiB */
        if (encode_bytes(dce, ENCODING_NDR, &iov, 3 * 1024 * 1024) ||
            iov.free != free || iov.offset != 4 + 3 * 1024 * 1024 ||
            iov.max_offset != 4 * 1024 * 1024) {
                printf("  3 MiB NDR: failed (offset %zu, max_offset %zu): "
                       "%s\n", iov.offset, iov.max_offset,
                       dcerpc_get_error(dce));
                failed = 1;
        } else {
                for (i = 0; i < 3 * 1024 * 1024; i++) {
                        if (iov.buf[4 + i] != (uint8_t)(i * 7)) {
                                printf("  3 MiB NDR: byte %u differs\n", i);
                                failed = 1;
                                break;
                        }
                }
        }
        dcerpc_free_iovec(&iov);

        /* YAML: a hex string, twice the size */
        if (encode_bytes(dce, ENCODING_YAML, &iov, 1024 * 1024) ||
            iov.offset < 2 * 1024 * 1024 ||
            strlen((char *)iov.buf) != iov.offset) {
                printf("  1 MiB YAML: failed (offset %zu): %s\n",
                       iov.offset, dcerpc_get_error(dce));
                failed = 1;
        }
        dcerpc_free_iovec(&iov);

        /* More than DCERPC_IOVEC_MAX_SIZE is refused */
        if (encode_bytes(dce, ENCODING_NDR, &iov,
                         DCERPC_IOVEC_MAX_SIZE + 1) == 0 ||
            iov.max_offset > DCERPC_IOVEC_MAX_SIZE) {
                printf("  over the limit: accepted (max_offset %zu)\n",
                       iov.max_offset);
                failed = 1;
        }
        dcerpc_free_iovec(&iov);

        /* A caller's buffer without .free = free does not grow */
        iov.buf = fixed;
        iov.max_offset = sizeof(fixed);
        if (encode_bytes(dce, ENCODING_NDR, &iov, 100) == 0 ||
            iov.buf != fixed || iov.max_offset != sizeof(fixed)) {
                printf("  fixed buffer: grew\n");
                failed = 1;
        }
        memset(&iov, 0, sizeof(iov));

        /* A caller's malloc()ed buffer with .free = free grows */
        iov.buf = malloc(16);
        iov.max_offset = 16;
        iov.free = free;
        if (iov.buf == NULL ||
            encode_bytes(dce, ENCODING_NDR, &iov, 100) ||
            iov.offset != 4 + 100 || iov.max_offset < 104) {
                printf("  malloc()ed buffer: did not grow: %s\n",
                       dcerpc_get_error(dce));
                failed = 1;
        }
        dcerpc_free_iovec(&iov);

        printf("  %s\n", failed ? "FAIL" : "PASS");
        dcerpc_destroy_context(dce);
        return failed;
}

/*
 * A context created without an smb2 context encodes and decodes (all the
 * other tests use one), and refuses to connect or call.
 */
static int test_no_smb2(void)
{
        struct dcerpc_context *dce;
        int failed = 0;
        int ret;

        printf("dcerpc context without an smb2 context\n");
        dce = dcerpc_create_context(NULL);
        if (dce == NULL) {
                printf("  dcerpc_create_context(NULL) failed\n");
                return 1;
        }
        if (dcerpc_get_smb2_context(dce) != NULL) {
                printf("  dcerpc_get_smb2_context() is not NULL\n");
                failed = 1;
        }
        ret = dcerpc_connect_context_async(dce, "srvsvc", NULL, NULL, NULL);
        if (ret != -EINVAL) {
                printf("  dcerpc_connect_context_async() returned %d\n", ret);
                failed = 1;
        }
        ret = dcerpc_call_async(dce, 0, NULL, NULL, NULL, 0, NULL, NULL);
        if (ret != -EINVAL) {
                printf("  dcerpc_call_async() returned %d\n", ret);
                failed = 1;
        }
        ret = dcerpc_connect_context(dce, "srvsvc", NULL);
        if (ret != -EINVAL) {
                printf("  dcerpc_connect_context() returned %d\n", ret);
                failed = 1;
        }
        if (dcerpc_call(dce, 0, NULL, NULL, NULL, 0) != NULL) {
                printf("  dcerpc_call() did not fail\n");
                failed = 1;
        }
        if (strstr(dcerpc_get_error(dce), "No smb2 context") == NULL) {
                printf("  unexpected error \"%s\"\n", dcerpc_get_error(dce));
                failed = 1;
        }
        printf("  %s\n", failed ? "FAIL" : "PASS");
        dcerpc_destroy_context(dce);
        return failed;
}

/*
 * RPC_UNICODE_STRING Length counts UTF-16 bytes: "a\xc3\xa5\xf0\x9f\x8c\x8e"
 * (a, a-ring, an emoji that is a surrogate pair) is 7 bytes of UTF-8 but
 * 4 UTF-16 code units, so Length is 8. Windows faults a request whose
 * Length does not match the string (it did, as 2 * strlen()).
 */
static int test_unicode_string_length(void)
{
        static const uint32_t flavors[] = {
                0, DCERPC_BIG_ENDIAN, DCERPC_NDR64,
                DCERPC_NDR64 | DCERPC_BIG_ENDIAN,
        };
        const char *str = "a\xc3\xa5\xf0\x9f\x8c\x8e";
        struct dcerpc_context *dce;
        int failed = 0;
        size_t i;

        printf("RPC_UNICODE_STRING Length of a non-ASCII string\n");
        dce = dcerpc_create_context(NULL);
        if (dce == NULL) {
                return 1;
        }
        for (i = 0; i < sizeof(flavors) / sizeof(flavors[0]); i++) {
                struct dcerpc_iovec iov = {0}, in;
                struct dcerpc_pdu *pdu;
                char *in_str = (char *)str, *out_str = NULL;
                uint16_t len;

                pdu = dcerpc_allocate_pdu(dce, DCERPC_ENCODE | ENCODING_NDR |
                                          flavors[i], sizeof(char *));
                if (pdu == NULL ||
                    dcerpc_do_coder("s", dce, pdu, &iov, &in_str,
                                    dcerpc_RPC_UNICODE_STRING_coder)) {
                        printf("  0x%08x: encode failed\n", flavors[i]);
                        failed = 1;
                        goto next;
                }
                len = (flavors[i] & DCERPC_BIG_ENDIAN) ?
                        (uint16_t)(iov.buf[0] << 8 | iov.buf[1]) :
                        (uint16_t)(iov.buf[1] << 8 | iov.buf[0]);
                if (len != 8) {
                        printf("  0x%08x: Length %u, expected 8\n",
                               flavors[i], len);
                        failed = 1;
                }
                dcerpc_free_pdu(dce, pdu);
                pdu = dcerpc_allocate_pdu(dce, DCERPC_DECODE | ENCODING_NDR |
                                          flavors[i], sizeof(char *));
                in = (struct dcerpc_iovec){ .buf = iov.buf,
                                            .max_offset = iov.offset };
                if (pdu == NULL ||
                    dcerpc_do_coder("s", dce, pdu, &in, &out_str,
                                    dcerpc_RPC_UNICODE_STRING_coder) ||
                    out_str == NULL || strcmp(out_str, str)) {
                        printf("  0x%08x: did not decode back\n", flavors[i]);
                        failed = 1;
                }
        next:
                if (pdu) {
                        dcerpc_free_pdu(dce, pdu);
                }
                dcerpc_free_iovec(&iov);
        }
        printf("  %s\n", failed ? "FAIL" : "PASS");
        dcerpc_destroy_context(dce);
        return failed;
}

/* DCE/RPC-only types have no XDR form: coding one fails */
static int test_xdr_refuses_sid(void)
{
        struct dcerpc_context *dce;
        struct dcerpc_iovec iov = {0};
        struct dcerpc_pdu *pdu;
        RPC_SID sid = {
                .Revision = 1,
                .SubAuthorityCount = 1,
                .IdentifierAuthority = { 0, 0, 0, 0, 0, 5 },
                .SubAuthority = { 21 },
        };
        int failed = 0;

        printf("XDR refuses an RPC_SID\n");
        dce = dcerpc_create_context(NULL);
        if (dce == NULL) {
                return 1;
        }
        pdu = dcerpc_allocate_pdu(dce, DCERPC_ENCODE | ENCODING_XDR,
                                  sizeof(RPC_SID));
        if (pdu == NULL) {
                printf("  %s\n", dcerpc_get_error(dce));
                failed = 1;
        } else if (dcerpc_sid_coder("Sid", dce, pdu, &iov, &sid) == 0) {
                printf("  an RPC_SID encoded\n");
                failed = 1;
        } else if (strstr(dcerpc_get_error(dce), "XDR") == NULL) {
                printf("  unexpected error \"%s\"\n", dcerpc_get_error(dce));
                failed = 1;
        }
        if (pdu) {
                dcerpc_free_pdu(dce, pdu);
        }
        dcerpc_free_iovec(&iov);
        printf("  %s\n", failed ? "FAIL" : "PASS");
        dcerpc_destroy_context(dce);
        return failed;
}

/*
 * A string in XDR is UTF-8, whatever its characters are in NDR. What is not
 * valid UTF-8 is neither sent nor accepted, nor is a NUL.
 */
static int test_xdr_strings(void)
{
        static const struct {
                const char *str;
                uint32_t len;
                int valid;
        } cases[] = {
                { "", 0, 1 },
                { "abc", 3, 1 },
                { "abcd", 4, 1 },
                /* 2, 3 and 4 byte sequences, the last a surrogate pair */
                { "\xc3\xa9", 2, 1 },
                { "\xe2\x82\xac", 3, 1 },
                { "\xf0\x9f\x98\x80", 4, 1 },
                { "\xe9", 1, 0 },                /* Latin-1 */
                { "a\xe2\x82", 3, 0 },           /* cut short */
                { "\xc0\xaf", 2, 0 },            /* overlong */
                { "\xed\xa0\x80", 3, 0 },        /* a surrogate */
                { "ab\0c", 4, 0 },
        };
        struct dcerpc_context *dce;
        int failed = 0;
        size_t i;

        printf("XDR strings are UTF-8\n");
        dce = dcerpc_create_context(NULL);
        if (dce == NULL) {
                return 1;
        }
        for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
                uint32_t len = cases[i].len, padded = (len + 3) & ~3u;
                uint8_t wire[12] = { 0, 0, 0, (uint8_t)len };
                char *in = (char *)(uintptr_t)cases[i].str, *out = NULL;
                struct dcerpc_iovec iov = { 0 };
                struct dcerpc_pdu *pdu;
                int rc;

                memcpy(wire + 4, cases[i].str, len);
                pdu = dcerpc_allocate_pdu(dce, DCERPC_DECODE | ENCODING_XDR,
                                          16);
                if (pdu == NULL) {
                        failed = 1;
                        break;
                }
                iov.buf = wire;
                iov.max_offset = 4 + padded;
                rc = dcerpc_utf16z_coder("Name", dce, pdu, &iov, &out);
                if ((rc == 0) != cases[i].valid ||
                    (rc == 0 && strcmp(out, in))) {
                        printf("  case %zu: decode returned %d\n", i, rc);
                        failed = 1;
                }
                dcerpc_free_pdu(dce, pdu);

                if (strlen(in) != len) {
                        continue;
                }
                pdu = dcerpc_allocate_pdu(dce, DCERPC_ENCODE | ENCODING_XDR,
                                          16);
                if (pdu == NULL) {
                        failed = 1;
                        break;
                }
                memset(&iov, 0, sizeof(iov));
                rc = dcerpc_utf16z_coder("Name", dce, pdu, &iov, &in);
                if ((rc == 0) != cases[i].valid ||
                    (rc == 0 && (iov.offset != 4 + padded ||
                                 memcmp(iov.buf, wire, 4 + padded)))) {
                        printf("  case %zu: encode returned %d\n", i, rc);
                        failed = 1;
                }
                dcerpc_free_pdu(dce, pdu);
                dcerpc_free_iovec(&iov);
        }
        printf("  %s\n", failed ? "FAIL" : "PASS");
        dcerpc_destroy_context(dce);
        return failed;
}

/*
 * A linked list is coded by recursion, so a reply with a very long one
 * must fail at the nesting limit instead of overflowing the stack.
 */
static int test_deep_list(void)
{
        static const uint32_t flavors[] = {
                ENCODING_XDR, ENCODING_NDR, ENCODING_NDR | DCERPC_NDR64,
        };
        const int n = 100000;
        struct codertest_ListNodes_req req = {0};
        struct dcerpc_context *dce;
        int failed = 0;
        size_t f;

        printf("A list of %d nodes is too deep\n", n);
        dce = dcerpc_create_context(NULL);
        if (dce == NULL) {
                return 1;
        }
        for (f = 0; f < sizeof(flavors) / sizeof(flavors[0]); f++) {
                int xdr = flavors[f] == ENCODING_XDR;
                size_t word = flavors[f] & DCERPC_NDR64 ? 8 : 4;
                size_t len = word + (size_t)n * 2 * word;
                uint8_t *buf = calloc(1, len);
                struct dcerpc_iovec iov = { .buf = buf, .max_offset = len };
                struct dcerpc_pdu *pdu;
                size_t o;
                int i;

                if (buf == NULL) {
                        failed = 1;
                        break;
                }
                /*
                 * XDR: TRUE, Value for each node, then FALSE. NDR: the
                 * referent of List, then Value and the Next referent (big
                 * enough to be read as non-zero in either byte order) of
                 * each node, the last one NULL.
                 */
                for (i = 0, o = 0; i < n; i++) {
                        if (xdr) {
                                buf[o + 3] = 1;
                        } else {
                                buf[o] = 1;
                        }
                        o += word;
                        buf[o] = 7;
                        o += word;
                }
                if (!xdr) {
                        memset(buf + o - word, 0, word);
                        len = o;
                } else {
                        len = o + 4;
                }
                iov.max_offset = len;

                pdu = dcerpc_allocate_pdu(dce, DCERPC_DECODE | flavors[f],
                                          sizeof(struct codertest_ListNodes_rep));
                if (pdu == NULL) {
                        free(buf);
                        failed = 1;
                        break;
                }
                dcerpc_set_request(pdu, &req);
                if (codertest_ListNodes_rep_coder("Response", dce, pdu, &iov,
                                dcerpc_get_pdu_payload(pdu)) == 0) {
                        printf("  0x%08x: decoded\n", flavors[f]);
                        failed = 1;
                } else if (strstr(dcerpc_get_error(dce), "nested") == NULL) {
                        printf("  0x%08x: unexpected error \"%s\"\n",
                               flavors[f], dcerpc_get_error(dce));
                        failed = 1;
                }
                dcerpc_free_pdu(dce, pdu);
                free(buf);
        }
        printf("  %s\n", failed ? "FAIL" : "PASS");
        dcerpc_destroy_context(dce);
        return failed;
}

/*
 * Decode text whose root key is key with the procedure's (qualified) name.
 * Returns 0 if it decodes.
 */
static int root_key_decode(struct dcerpc_context *dce,
                           const struct dcerpc_procedure *proc,
                           uint32_t encoding, const char *text)
{
        struct dcerpc_pdu *pdu;
        struct dcerpc_iovec iov = {
                .buf = discard_const(text),
                .max_offset = strlen(text) + 1,
        };
        int ret;

        pdu = dcerpc_allocate_pdu(dce, DCERPC_DECODE | encoding,
                                  proc->req_size);
        if (pdu == NULL) {
                return -1;
        }
        ret = dcerpc_do_coder(proc->name, dce, pdu, &iov,
                              dcerpc_get_pdu_payload(pdu), proc->req_coder);
        dcerpc_free_pdu(dce, pdu);
        return ret;
}

/*
 * The procedure is named codertest.UnnamedArm. It encodes under that name,
 * and decodes with or without the interface, but not under another name.
 */
static int test_root_key(void)
{
        static const uint32_t encodings[] = { ENCODING_YAML, ENCODING_JSON };
        static const char *const keys[] = {
                "codertest.UnnamedArm", "UnnamedArm", "NamedArm",
                "lsa.UnnamedArm",
        };
        const struct dcerpc_procedure *proc;
        struct codertest_UnnamedArm_req req = {
                .Arm = { .Level = CODERTEST_ArmWide, .Wide = { .Big = 1 },
                         .After = 2 },
        };
        struct dcerpc_context *dce;
        int failed = 0;
        size_t e, k;

        printf("A procedure is named <interface>.<procedure>\n");
        for (proc = codertest_procs; proc->name; proc++) {
                if (proc->opnum == CODERTEST_UNNAMEDARM) {
                        break;
                }
        }
        if (proc->name == NULL || strcmp(proc->name, "codertest.UnnamedArm")) {
                printf("  the procedure is named %s\n",
                       proc->name ? proc->name : "(none)");
                printf("  FAIL\n");
                return 1;
        }
        if (strcmp(codertest2_procs[0].name, "codertest2.FixedBytes")) {
                printf("  the procedure is named %s\n",
                       codertest2_procs[0].name);
                printf("  FAIL\n");
                return 1;
        }
        dce = dcerpc_create_context(NULL);
        if (dce == NULL) {
                return 1;
        }
        for (e = 0; e < sizeof(encodings) / sizeof(encodings[0]); e++) {
                struct dcerpc_iovec iov = {0};
                struct dcerpc_pdu *pdu;
                char *text, *rest, *p;

                pdu = dcerpc_allocate_pdu(dce, DCERPC_ENCODE | encodings[e],
                                          proc->req_size);
                if (pdu == NULL ||
                    dcerpc_do_coder(proc->name, dce, pdu, &iov, &req,
                                    proc->req_coder)) {
                        printf("  0x%08x: encode failed\n", encodings[e]);
                        failed = 1;
                        dcerpc_free_pdu(dce, pdu);
                        dcerpc_free_iovec(&iov);
                        continue;
                }
                dcerpc_free_pdu(dce, pdu);
                p = strstr((char *)iov.buf, proc->name);
                if (p == NULL || strspn((char *)iov.buf, "{ \n\"") !=
                    (size_t)(p - (char *)iov.buf)) {
                        printf("  0x%08x: root key is not %s:\n%s\n",
                               encodings[e], proc->name, (char *)iov.buf);
                        failed = 1;
                }
                rest = p ? p + strlen(proc->name) : "";
                for (k = 0; k < sizeof(keys) / sizeof(keys[0]); k++) {
                        int want = k < 2;

                        text = malloc(iov.offset + strlen(keys[k]) + 1);
                        if (text == NULL) {
                                failed = 1;
                                continue;
                        }
                        sprintf(text, "%.*s%s%s",
                                p ? (int)(p - (char *)iov.buf) : 0,
                                (char *)iov.buf, keys[k], rest);
                        if ((root_key_decode(dce, proc, encodings[e],
                                             text) == 0) != want) {
                                printf("  0x%08x: %s %s\n", encodings[e],
                                       keys[k], want ? "does not decode" :
                                       "decodes");
                                failed = 1;
                        }
                        free(text);
                }
                dcerpc_free_iovec(&iov);
        }
        printf("  %s\n", failed ? "FAIL" : "PASS");
        dcerpc_destroy_context(dce);
        return failed;
}

/*
 * A union can be left out of the text if its arm is empty, not if the arm
 * is a structure coded in place.
 */
static int test_union_left_out(void)
{
        static const struct {
                uint32_t encoding;
                const char *text;
                int ok;
        } texts[] = {
                { ENCODING_YAML, "NamedArm: Request\n  Arm:\n"
                  "    Level: ArmSmall\n    After: 2\n", 1 },
                { ENCODING_YAML, "NamedArm: Request\n  Arm:\n"
                  "    Level: ArmWide\n    After: 2\n", 0 },
                { ENCODING_JSON, "{ \"NamedArm\": { \"Arm\": {\n"
                  "  \"Level\": \"ArmSmall\", \"After\": 2 } } }\n", 1 },
                { ENCODING_JSON, "{ \"NamedArm\": { \"Arm\": {\n"
                  "  \"Level\": \"ArmWide\", \"After\": 2 } } }\n", 0 },
        };
        const struct dcerpc_procedure *proc;
        struct dcerpc_context *dce;
        int failed = 0;
        size_t i;

        printf("A union with an empty arm can be left out\n");
        for (proc = codertest_procs; proc->name; proc++) {
                if (proc->opnum == CODERTEST_NAMEDARM) {
                        break;
                }
        }
        dce = dcerpc_create_context(NULL);
        if (dce == NULL || proc->name == NULL) {
                return 1;
        }
        for (i = 0; i < sizeof(texts) / sizeof(texts[0]); i++) {
                if ((root_key_decode(dce, proc, texts[i].encoding,
                                     texts[i].text) == 0) != texts[i].ok) {
                        printf("  text %d %s\n", (int)i, texts[i].ok ?
                               "does not decode" : "decodes");
                        failed = 1;
                }
        }
        printf("  %s\n", failed ? "FAIL" : "PASS");
        dcerpc_destroy_context(dce);
        return failed;
}

int main(void)
{
        int ret = test_pdu_flags();

        ret |= test_unicode_string_length();

        ret |= test_growable_iovec();
        ret |= test_no_smb2();
        ret |= test_xdr_refuses_sid();
        ret |= test_xdr_strings();
        ret |= test_deep_list();
        ret |= test_root_key();
        ret |= test_union_left_out();
        return run_coder_tests(test_cases,
                               sizeof(test_cases) / sizeof(test_cases[0])) |
                ret;
}
