/* -*-  mode:c; tab-width:8; c-basic-offset:8; indent-tabs-mode:nil;  -*- */
/*
   Copyright (C) 2026 by Ronnie Sahlberg <ronniesahlberg@gmail.com>

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#ifdef HAVE_STDINT_H
#include <stdint.h>
#endif

#ifdef HAVE_STDLIB_H
#include <stdlib.h>
#endif

#ifdef HAVE_STRING_H
#include <string.h>
#endif

#ifdef STDC_HEADERS
#include <stddef.h>
#endif

#ifdef HAVE_SYS_TYPES_H
#include <sys/types.h>
#endif

#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif

#include <errno.h>
#include <stdio.h>
#ifdef HAVE_ARPA_INET_H
#include <arpa/inet.h>
#endif
#ifdef HAVE_NETINET_IN_H
#include <netinet/in.h>
#endif
#ifdef HAVE_SYS_SOCKET_H
#include <sys/socket.h>
#endif


#include <dcerpc/dcerpc.h>
#include <dcerpc/epm.h>
#include "dcerpc-private.h"

/*
 * A conformance or variance value (max_count, offset, actual_count): 32
 * bits in NDR32, 64 bits in NDR64. Values above 32 bits are rejected.
 */
static int
epm_count_coder(char *name, struct dcerpc_context *dce,
                struct dcerpc_pdu *pdu, struct dcerpc_iovec *iov, uint32_t *count)
{
        uint64_t v = 0;

        if (dcerpc_pdu_direction(pdu) == DCERPC_ENCODE) {
                v = *count;
        }
        if (ndr_uint3264_coder(name, dce, pdu, iov, &v)) {
                return -1;
        }
        if (v > UINT32_MAX) {
                return -1;
        }
        *count = (uint32_t)v;
        return 0;
}

/**********************
 * Tower parsing helpers (C706 Appendix L encoding, little-endian counts)
 **********************/
static uint16_t
epm_get_le16(const uint8_t *p)
{
        return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static uint16_t
epm_get_be16(const uint8_t *p)
{
        return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t
epm_get_be32(const uint8_t *p)
{
        return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
               ((uint32_t)p[2] << 8) | p[3];
}

/*
 * Walk floors: each floor is lhs_count(2) + lhs + rhs_count(2) + rhs
 */
static int
epm_tower_floor_at(const uint8_t *data, uint32_t len, int index,
                   const uint8_t **lhs, uint16_t *lhs_len,
                   const uint8_t **rhs, uint16_t *rhs_len)
{
        uint16_t nfloors;
        uint32_t o = 0;
        int i;

        if (len < 2) {
                return -1;
        }
        nfloors = epm_get_le16(data);
        o = 2;
        for (i = 0; i < nfloors; i++) {
                uint16_t lh, rh;

                if (o + 2 > len) {
                        return -1;
                }
                lh = epm_get_le16(data + o);
                o += 2;
                if (o + lh + 2 > len) {
                        return -1;
                }
                if (i == index) {
                        *lhs = data + o;
                        *lhs_len = lh;
                        o += lh;
                        rh = epm_get_le16(data + o);
                        o += 2;
                        if (o + rh > len) {
                                return -1;
                        }
                        *rhs = data + o;
                        *rhs_len = rh;
                        return 0;
                }
                o += lh;
                rh = epm_get_le16(data + o);
                o += 2 + rh;
        }
        return -1;
}

/**********************
 * Towers in YAML/JSON: one line of text for each floor
 *
 *   NumFloors: 5
 *   Floors:
 *     - UUID d95afe70-a6d5-4259-822e-2c84da1ddb0d v1.0
 *     - NDR32
 *     - NCACN
 *     - TCP 49664
 *     - IP 192.168.124.91
 *
 * NDR32, NDR64 and XDR are the UUIDs of these transfer syntaxes. A floor with
 * something else than its protocol usually has is shown as the protocol
 * identifier, and the rest of the left and the right hand side in hex, or
 * "-" if there is none: 0x10 - 666f6f
 **********************/
#define EPM_MAX_TEXT_FLOORS 32
#define EPM_MAX_FLOOR_TEXT 1024

static const struct epm_floor_name {
        const char *name;
        uint8_t proto;
        enum epm_floor_rhs {
                EPM_RHS_MINOR,          /* a version of 0 */
                EPM_RHS_PORT,
                EPM_RHS_IP,
                EPM_RHS_PROGRAM,
                EPM_RHS_STRING
        } rhs;
} epm_floor_names[] = {
        { "NCACN",   EPM_PROTOCOL_NCACN,      EPM_RHS_MINOR },
        { "NCADG",   EPM_PROTOCOL_NCADG,      EPM_RHS_MINOR },
        { "NCALRPC", EPM_PROTOCOL_NCALRPC,    EPM_RHS_MINOR },
        { "ONC-RPC", EPM_PROTOCOL_ONC_RPC,    EPM_RHS_PROGRAM },
        { "TCP",     EPM_PROTOCOL_TCP,        EPM_RHS_PORT },
        { "UDP",     EPM_PROTOCOL_UDP,        EPM_RHS_PORT },
        { "HTTP",    EPM_PROTOCOL_HTTP,       EPM_RHS_PORT },
        { "IP",      EPM_PROTOCOL_IP,         EPM_RHS_IP },
        { "PIPE",    EPM_PROTOCOL_SMB,        EPM_RHS_STRING },
        { "LRPC",    EPM_PROTOCOL_NAMED_PIPE, EPM_RHS_STRING },
        { "NETBIOS", EPM_PROTOCOL_NETBIOS,    EPM_RHS_STRING },
};
#define EPM_NUM_FLOOR_NAMES \
        (sizeof(epm_floor_names) / sizeof(epm_floor_names[0]))

static const struct epm_syntax_name {
        const char *name;
        const char *text;
} epm_syntax_names[] = {
        { "NDR32", "UUID 8a885d04-1ceb-11c9-9fe8-08002b104860 v2.0" },
        { "NDR64", "UUID 71710533-beba-4937-8319-b5dbef9ccc36 v1.0" },
        /* libdcerpc's own, for ncacn_onc_xdr */
        { "XDR",   "UUID 1023ad46-cb80-49b6-8ffc-114901fa1f10 v1.0" },
};
#define EPM_NUM_SYNTAX_NAMES \
        (sizeof(epm_syntax_names) / sizeof(epm_syntax_names[0]))

static int
epm_hex_digit(char c)
{
        if (c >= '0' && c <= '9') {
                return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
                return c - 'a' + 10;
        }
        if (c >= 'A' && c <= 'F') {
                return c - 'A' + 10;
        }
        return -1;
}

/* "-" or hex up to the end of the word. Returns its length, or -1. */
static int
epm_parse_hex(const char **text, uint8_t *out, size_t max)
{
        const char *p = *text;
        size_t n = 0;

        if (*p == '-') {
                p++;
        } else {
                while (*p != '\0' && *p != ' ') {
                        int hi = epm_hex_digit(p[0]);
                        int lo = hi < 0 ? -1 : epm_hex_digit(p[1]);

                        if (lo < 0 || n == max) {
                                return -1;
                        }
                        out[n++] = (uint8_t)(hi << 4 | lo);
                        p += 2;
                }
                if (n == 0) {
                        return -1;
                }
        }
        if (*p == ' ') {
                p++;
        }
        *text = p;
        return (int)n;
}

static void
epm_put_le16(uint8_t *p, unsigned v)
{
        p[0] = (uint8_t)v;
        p[1] = (uint8_t)(v >> 8);
}

/*
 * The floor that text describes: lhs_count, lhs, rhs_count and rhs, in out
 * (of EPM_MAX_FLOOR_TEXT bytes, which is always enough). Returns its size,
 * or -1.
 */
static int
epm_floor_from_text(const char *text, uint8_t *out)
{
        unsigned int d[11], major, minor, port, program, ip[4];
        const struct epm_floor_name *f;
        const char *arg;
        uint8_t *rhs;
        size_t i, len;
        int n = 0;

        if (strlen(text) >= EPM_MAX_FLOOR_TEXT / 2) {
                return -1;
        }
        for (i = 0; i < EPM_NUM_SYNTAX_NAMES; i++) {
                if (!strcmp(text, epm_syntax_names[i].name)) {
                        text = epm_syntax_names[i].text;
                }
        }
        if (sscanf(text, "UUID %8x-%4x-%4x-%2x%2x-%2x%2x%2x%2x%2x%2x"
                   " v%5u.%5u%n", &d[0], &d[1], &d[2], &d[3], &d[4], &d[5],
                   &d[6], &d[7], &d[8], &d[9], &d[10], &major, &minor,
                   &n) == 13 && text[n] == '\0' && major <= 0xffff &&
            minor <= 0xffff) {
                epm_put_le16(out, 19);
                out[2] = EPM_PROTOCOL_UUID;
                epm_put_le16(out + 3, d[0]);
                epm_put_le16(out + 5, d[0] >> 16);
                epm_put_le16(out + 7, d[1]);
                epm_put_le16(out + 9, d[2]);
                for (i = 0; i < 8; i++) {
                        out[11 + i] = (uint8_t)d[3 + i];
                }
                epm_put_le16(out + 19, major);
                epm_put_le16(out + 21, 2);
                epm_put_le16(out + 23, minor);
                return 25;
        }
        if (text[0] == '0' && text[1] == 'x') {
                int lhs_len, rhs_len;

                text += 2;
                if (epm_parse_hex(&text, out + 2, 1) != 1) {
                        return -1;
                }
                lhs_len = epm_parse_hex(&text, out + 3,
                                        EPM_MAX_FLOOR_TEXT / 2);
                if (lhs_len < 0) {
                        return -1;
                }
                epm_put_le16(out, 1 + lhs_len);
                rhs = out + 3 + lhs_len;
                rhs_len = epm_parse_hex(&text, rhs + 2,
                                        EPM_MAX_FLOOR_TEXT / 4);
                if (rhs_len < 0 || *text != '\0') {
                        return -1;
                }
                epm_put_le16(rhs, rhs_len);
                return 5 + lhs_len + rhs_len;
        }

        for (i = 0; i < EPM_NUM_FLOOR_NAMES; i++) {
                f = &epm_floor_names[i];
                len = strlen(f->name);
                if (!strncmp(text, f->name, len) &&
                    text[len] == (f->rhs == EPM_RHS_MINOR ? '\0' : ' ')) {
                        break;
                }
        }
        if (i == EPM_NUM_FLOOR_NAMES) {
                return -1;
        }
        arg = text + len + 1;
        epm_put_le16(out, 1);
        out[2] = f->proto;
        rhs = out + 5;
        switch (f->rhs) {
        case EPM_RHS_MINOR:
                epm_put_le16(rhs, 0);
                len = 2;
                break;
        case EPM_RHS_PORT:
                if (sscanf(arg, "%5u%n", &port, &n) != 1 ||
                    arg[n] != '\0' || port > 0xffff) {
                        return -1;
                }
                rhs[0] = (uint8_t)(port >> 8);
                rhs[1] = (uint8_t)port;
                len = 2;
                break;
        case EPM_RHS_IP:
                if (sscanf(arg, "%3u.%3u.%3u.%3u%n", &ip[0], &ip[1], &ip[2],
                           &ip[3], &n) != 4 || arg[n] != '\0') {
                        return -1;
                }
                for (i = 0; i < 4; i++) {
                        if (ip[i] > 255) {
                                return -1;
                        }
                        rhs[i] = (uint8_t)ip[i];
                }
                len = 4;
                break;
        case EPM_RHS_PROGRAM:
                if (strlen(arg) > 10 ||
                    sscanf(arg, "%10u%n", &program, &n) != 1 ||
                    arg[n] != '\0') {
                        return -1;
                }
                rhs[0] = (uint8_t)(program >> 24);
                rhs[1] = (uint8_t)(program >> 16);
                rhs[2] = (uint8_t)(program >> 8);
                rhs[3] = (uint8_t)program;
                len = 4;
                break;
        default:
                len = strlen(arg) + 1;
                memcpy(rhs, arg, len);
                break;
        }
        epm_put_le16(out + 3, (unsigned)len);
        return (int)(5 + len);
}

static char *
epm_print_hex(char *p, const uint8_t *data, size_t len)
{
        size_t i;

        if (len == 0) {
                *p++ = '-';
        }
        for (i = 0; i < len; i++) {
                p += sprintf(p, "%02x", data[i]);
        }
        *p = '\0';
        return p;
}

/* A string that is the same after it was written and read as text */
static int
epm_is_text(const uint8_t *s, size_t len)
{
        size_t i;

        if (len < 2 || s[len - 1] != '\0' || s[0] == ' ' ||
            s[len - 2] == ' ') {
                return 0;
        }
        for (i = 0; i < len - 1; i++) {
                if (s[i] < 0x20 || s[i] > 0x7e) {
                        return 0;
                }
        }
        return 1;
}

/*
 * text has EPM_MAX_FLOOR_TEXT bytes. -1 if the floor can not be shown such
 * that epm_floor_from_text() gives the same again.
 */
static int
epm_floor_to_text(const uint8_t *lhs, uint16_t lhs_len, const uint8_t *rhs,
                  uint16_t rhs_len, char *text)
{
        const struct epm_floor_name *f = NULL;
        size_t i;
        char *p;

        /* As hex it takes 5 characters for the protocol, 2 per byte, ... */
        if (lhs_len == 0 || lhs_len + rhs_len > EPM_MAX_FLOOR_TEXT / 4 - 8) {
                return -1;
        }
        if (lhs[0] == EPM_PROTOCOL_UUID && lhs_len == 19 && rhs_len == 2) {
                sprintf(text, "UUID %02x%02x%02x%02x-%02x%02x-%02x%02x-"
                        "%02x%02x-%02x%02x%02x%02x%02x%02x v%u.%u",
                        lhs[4], lhs[3], lhs[2], lhs[1], lhs[6], lhs[5],
                        lhs[8], lhs[7], lhs[9], lhs[10], lhs[11], lhs[12],
                        lhs[13], lhs[14], lhs[15], lhs[16],
                        epm_get_le16(lhs + 17), epm_get_le16(rhs));
                for (i = 0; i < EPM_NUM_SYNTAX_NAMES; i++) {
                        if (!strcmp(text, epm_syntax_names[i].text)) {
                                strcpy(text, epm_syntax_names[i].name);
                        }
                }
                return 0;
        }
        for (i = 0; i < EPM_NUM_FLOOR_NAMES && lhs_len == 1; i++) {
                if (epm_floor_names[i].proto == lhs[0]) {
                        f = &epm_floor_names[i];
                }
        }
        if (f && f->rhs == EPM_RHS_MINOR && rhs_len == 2 &&
            epm_get_le16(rhs) == 0) {
                strcpy(text, f->name);
        } else if (f && f->rhs == EPM_RHS_PORT && rhs_len == 2) {
                sprintf(text, "%s %u", f->name, epm_get_be16(rhs));
        } else if (f && f->rhs == EPM_RHS_IP && rhs_len == 4) {
                sprintf(text, "%s %u.%u.%u.%u", f->name, rhs[0], rhs[1],
                        rhs[2], rhs[3]);
        } else if (f && f->rhs == EPM_RHS_PROGRAM && rhs_len == 4) {
                sprintf(text, "%s %u", f->name, epm_get_be32(rhs));
        } else if (f && f->rhs == EPM_RHS_STRING &&
                   epm_is_text(rhs, rhs_len)) {
                sprintf(text, "%s %s", f->name, (const char *)rhs);
        } else {
                p = text + sprintf(text, "0x%02x ", lhs[0]);
                p = epm_print_hex(p, lhs + 1, lhs_len - 1);
                *p++ = ' ';
                epm_print_hex(p, rhs, rhs_len);
        }
        return 0;
}

/*
 * The floors of twr as text, in pdu's memory. Returns how many, or -1 if
 * they would not give the same tower again.
 */
static int
epm_tower_to_floors(struct dcerpc_pdu *pdu, const struct epm_twr_t *twr,
                    char **floors)
{
        const uint8_t *data = twr->TowerOctetString, *lhs, *rhs;
        uint8_t check[EPM_MAX_FLOOR_TEXT];
        char text[EPM_MAX_FLOOR_TEXT];
        uint16_t lhs_len, rhs_len;
        uint32_t o = 2;
        int i, n, len;

        if (data == NULL || twr->TowerLength < 2) {
                return -1;
        }
        n = epm_get_le16(data);
        if (n == 0 || n > EPM_MAX_TEXT_FLOORS) {
                return -1;
        }
        for (i = 0; i < n; i++) {
                if (epm_tower_floor_at(data, twr->TowerLength, i, &lhs,
                                       &lhs_len, &rhs, &rhs_len) ||
                    epm_floor_to_text(lhs, lhs_len, rhs, rhs_len, text)) {
                        return -1;
                }
                len = epm_floor_from_text(text, check);
                if (len < 0 || (uint32_t)len > twr->TowerLength - o ||
                    memcmp(check, data + o, (size_t)len)) {
                        return -1;
                }
                o += (uint32_t)len;
                floors[i] = dcerpc_alloc_data(pdu, strlen(text) + 1);
                if (floors[i] == NULL) {
                        return -1;
                }
                strcpy(floors[i], text);
        }
        return o == twr->TowerLength ? n : -1;
}

static int
epm_tower_from_floors(struct dcerpc_context *dce, struct dcerpc_pdu *pdu,
                      struct epm_twr_t *twr, char **floors, uint32_t n)
{
        uint8_t *data;
        uint32_t i, o = 2;
        int len;

        data = dcerpc_alloc_data(pdu, 2 + (size_t)n * EPM_MAX_FLOOR_TEXT);
        if (data == NULL) {
                return -1;
        }
        epm_put_le16(data, n);
        for (i = 0; i < n; i++) {
                len = floors[i] ? epm_floor_from_text(floors[i], data + o) :
                        -1;
                if (len < 0) {
                        dcerpc_set_error(dce, "Bad tower floor \"%s\"",
                                         floors[i] ? floors[i] : "");
                        return -1;
                }
                o += (uint32_t)len;
        }
        twr->TowerLength = o;
        twr->TowerOctetString = data;
        return 0;
}

/* As the floors, or as TowerLength and the bytes in hex */
static int
epm_twr_text_coder(struct dcerpc_context *dce, struct dcerpc_pdu *pdu,
                   struct dcerpc_iovec *iov, struct epm_twr_t *twr)
{
        char *floors[EPM_MAX_TEXT_FLOORS] = { NULL };
        struct dcerpc_bytes bytes;
        uint32_t num = 0;
        int decode = dcerpc_pdu_direction(pdu) == DCERPC_DECODE;
        int as_floors, n;

        if (decode) {
                const char *key;

                if (dcerpc_pdu_encoding(pdu) == ENCODING_YAML) {
                        key = dcerpc_pdu_yaml_key(pdu);
                } else {
                        if (dcerpc_json_next_key(pdu, iov)) {
                                return -1;
                        }
                        key = dcerpc_pdu_json_key(pdu);
                }
                as_floors = key != NULL && !strcmp(key, "NumFloors");
        } else {
                n = epm_tower_to_floors(pdu, twr, floors);
                as_floors = n > 0;
                num = as_floors ? (uint32_t)n : 0;
        }

        if (as_floors) {
                if (dcerpc_uint32_coder("NumFloors", dce, pdu, iov, &num)) {
                        return -1;
                }
                if (num > EPM_MAX_TEXT_FLOORS) {
                        dcerpc_set_error(dce, "Too many tower floors");
                        return -1;
                }
                if (dcerpc_scalar_carray_coder("Floors", dce, pdu, iov, num,
                                               floors, sizeof(floors[0]),
                                               dcerpc_utf16_coder)) {
                        return -1;
                }
                return decode ? epm_tower_from_floors(dce, pdu, twr, floors,
                                                      num) : 0;
        }

        if (dcerpc_uint32_coder("TowerLength", dce, pdu, iov,
                                &twr->TowerLength)) {
                return -1;
        }
        bytes.len = twr->TowerLength;
        bytes.data = twr->TowerOctetString;
        if (dcerpc_bytes_coder("TowerOctetString", dce, pdu, iov, &bytes)) {
                return -1;
        }
        if (decode) {
                twr->TowerLength = bytes.len;
                twr->TowerOctetString = bytes.data;
        }
        return 0;
}

/**********************
 * twr_t
 *
 *   unsigned32 TowerLength;
 *   [size_is(TowerLength)] byte TowerOctetString[];
 *
 * A conformant structure, so in NDR its conformance comes first: max_count
 * (= TowerLength; 32 bits in NDR32, 64 in NDR64), then TowerLength,
 * then the bytes ([C706] 14.3.7.1). For YAML/JSON see above.
 **********************/
int
dcerpc_epm_twr_coder(char *name, struct dcerpc_context *dce,
              struct dcerpc_pdu *pdu,
              struct dcerpc_iovec *iov,
              void *ptr)
{
        struct epm_twr_t *twr = ptr;
        uint32_t max_count = 0;
        uint32_t len = 0;
        uint32_t i;

        if (dcerpc_xdr_refuse(dce, pdu, "twr_t")) {
                return -1;
        }
        if (dcerpc_pdu_encoding(pdu) != ENCODING_NDR) {
                return epm_twr_text_coder(dce, pdu, iov, twr);
        }

        if (dcerpc_pdu_direction(pdu) == DCERPC_ENCODE) {
                max_count = twr->TowerLength;
                len = twr->TowerLength;
        }
        if (epm_count_coder("MaxCount", dce, pdu, iov, &max_count)) {
                return -1;
        }
        if (dcerpc_uint32_coder("TowerLength", dce, pdu, iov, &len)) {
                return -1;
        }
        if (dcerpc_get_cr(pdu)) {
                return 0;
        }
        if (dcerpc_pdu_direction(pdu) == DCERPC_DECODE) {
                if (len != max_count || max_count > 0x10000 || iov->offset < 0 ||
                    (uint64_t)iov->offset + max_count > iov->max_offset) {
                        return -1;
                }
                twr->TowerLength = len;
                twr->TowerOctetString = NULL;
                if (max_count) {
                        twr->TowerOctetString = dcerpc_alloc_data(pdu,
                                                                    max_count);
                        if (twr->TowerOctetString == NULL) {
                                return -1;
                        }
                }
        }
        for (i = 0; i < max_count; i++) {
                if (ndr_uint8_coder("TowerOctetString", dce, pdu, iov,
                                    &twr->TowerOctetString[i])) {
                        return -1;
                }
        }
        return 0;
}

int
dcerpc_epm_twr_struct_coder(char *name, struct dcerpc_context *dce,
                     struct dcerpc_pdu *pdu,
                     struct dcerpc_iovec *iov,
                     void *ptr)
{
        /* TowerLength and bytes; the hoisted max_count is not a member */
        return dcerpc_aligned_struct_coder(name, dce, pdu, iov, ptr,
                                           dcerpc_epm_twr_coder, 4, 4);
}

/**********************
 * Annotation: [string] char annotation[64]
 * Wire (MIDL/Windows): varying string — offset, actual_count, bytes
 **********************/
int
dcerpc_epm_annotation_coder(char *name, struct dcerpc_context *dce,
                     struct dcerpc_pdu *pdu,
                     struct dcerpc_iovec *iov,
                     void *ptr)
{
        char **ann = ptr;
        uint32_t off = 0;
        uint32_t actual = 0;
        uint32_t i;
        const char *s;
        char *out;

        if (dcerpc_pdu_encoding(pdu) != ENCODING_NDR) {
                return dcerpc_utf16z_coder(name, dce, pdu, iov, ann);
        }

        if (dcerpc_get_cr(pdu)) {
                return 0;
        }

        if (dcerpc_pdu_direction(pdu) == DCERPC_ENCODE) {
                s = *ann ? *ann : "";
                actual = (uint32_t)strlen(s) + 1;
                if (actual > EPM_MAX_ANNOTATION_SIZE) {
                        actual = EPM_MAX_ANNOTATION_SIZE;
                }
                if (epm_count_coder("Offset", dce, pdu, iov, &off)) {
                        return -1;
                }
                if (epm_count_coder("ActualCount", dce, pdu, iov,
                                        &actual)) {
                        return -1;
                }
                for (i = 0; i < actual; i++) {
                        uint8_t ch = (i + 1 == actual) ? 0 : (uint8_t)s[i];

                        if (ndr_uint8_coder("Annotation", dce, pdu, iov,
                                            &ch)) {
                                return -1;
                        }
                }
                return 0;
        }

        /* DECODE */
        if (epm_count_coder("Offset", dce, pdu, iov, &off)) {
                return -1;
        }
        if (epm_count_coder("ActualCount", dce, pdu, iov, &actual)) {
                return -1;
        }
        if (actual == 0) {
                *ann = NULL;
                return 0;
        }
        if (actual > EPM_MAX_ANNOTATION_SIZE || iov->offset < 0 ||
            (uint64_t)iov->offset + actual > iov->max_offset) {
                return -1;
        }
        out = dcerpc_alloc_data(pdu, actual);
        if (out == NULL) {
                return -1;
        }
        for (i = 0; i < actual; i++) {
                if (ndr_uint8_coder("Annotation", dce, pdu, iov,
                                    (uint8_t *)&out[i])) {
                        return -1;
                }
        }
        out[actual - 1] = '\0';
        *ann = out;
        return 0;
}

int
dcerpc_epm_tower_get_ncacn_np(const struct epm_twr_t *twr,
                       char **pipe_out, char **host_out)
{
        const uint8_t *lhs, *rhs;
        uint16_t lh, rh;
        char *pipe = NULL, *host = NULL;

        if (twr == NULL || twr->TowerOctetString == NULL) {
                return -1;
        }
        /* Floor 2: ncalrpc has a named pipe floor too, for its port */
        if (epm_tower_floor_at(twr->TowerOctetString, twr->TowerLength,
                               2, &lhs, &lh, &rhs, &rh)) {
                return -1;
        }
        if (lh < 1 || lhs[0] != EPM_PROTOCOL_NCACN) {
                return -1;
        }
        /* Floor 3 (0-based index 3): SMB / pipe name */
        if (epm_tower_floor_at(twr->TowerOctetString, twr->TowerLength,
                               3, &lhs, &lh, &rhs, &rh)) {
                return -1;
        }
        if (lh < 1 || (lhs[0] != EPM_PROTOCOL_SMB &&
                       lhs[0] != EPM_PROTOCOL_NAMED_PIPE)) {
                return -1;
        }
        pipe = malloc(rh ? rh : 1);
        if (pipe == NULL) {
                return -1;
        }
        if (rh) {
                memcpy(pipe, rhs, rh);
                pipe[rh - 1] = '\0';
        } else {
                pipe[0] = '\0';
        }
        /* Floor 4: NetBIOS host */
        if (epm_tower_floor_at(twr->TowerOctetString, twr->TowerLength,
                               4, &lhs, &lh, &rhs, &rh) == 0 &&
            lh >= 1 && lhs[0] == EPM_PROTOCOL_NETBIOS) {
                host = malloc(rh ? rh : 1);
                if (host == NULL) {
                        free(pipe);
                        return -1;
                }
                if (rh) {
                        memcpy(host, rhs, rh);
                        host[rh - 1] = '\0';
                } else {
                        host[0] = '\0';
                }
        }
        if (pipe_out) {
                *pipe_out = pipe;
        } else {
                free(pipe);
        }
        if (host_out) {
                *host_out = host;
        } else {
                free(host);
        }
        return 0;
}

int
dcerpc_epm_tower_get_ncalrpc(const struct epm_twr_t *twr, char **port_out)
{
        const uint8_t *lhs, *rhs;
        uint16_t lh, rh;
        char *port;

        if (twr == NULL || twr->TowerOctetString == NULL) {
                return -1;
        }
        if (epm_tower_floor_at(twr->TowerOctetString, twr->TowerLength,
                               2, &lhs, &lh, &rhs, &rh)) {
                return -1;
        }
        if (lh < 1 || lhs[0] != EPM_PROTOCOL_NCALRPC) {
                return -1;
        }
        /* Floor 3: port name */
        if (epm_tower_floor_at(twr->TowerOctetString, twr->TowerLength,
                               3, &lhs, &lh, &rhs, &rh)) {
                return -1;
        }
        if (lh < 1 || lhs[0] != EPM_PROTOCOL_NAMED_PIPE) {
                return -1;
        }
        if (port_out) {
                port = malloc(rh ? rh : 1);
                if (port == NULL) {
                        return -1;
                }
                if (rh) {
                        memcpy(port, rhs, rh);
                        port[rh - 1] = '\0';
                } else {
                        port[0] = '\0';
                }
                *port_out = port;
        }
        return 0;
}

/*
 * The towers with a port: rpc is the protocol of floor 3, and protocol that of
 * floor 4
 */
static int
epm_tower_get_port(const struct epm_twr_t *twr, uint8_t rpc, uint8_t protocol,
                   char **ipv4_out, uint16_t *port_out)
{
        const uint8_t *lhs, *rhs;
        uint16_t lh, rh;
        uint16_t port;
        char ipbuf[INET_ADDRSTRLEN];

        if (twr == NULL || twr->TowerOctetString == NULL) {
                return -1;
        }
        if (epm_tower_floor_at(twr->TowerOctetString, twr->TowerLength,
                               2, &lhs, &lh, &rhs, &rh)) {
                return -1;
        }
        if (lh < 1 || lhs[0] != rpc) {
                return -1;
        }
        if (epm_tower_floor_at(twr->TowerOctetString, twr->TowerLength,
                               3, &lhs, &lh, &rhs, &rh)) {
                return -1;
        }
        if (lh < 1 || lhs[0] != protocol || rh < 2) {
                return -1;
        }
        port = epm_get_be16(rhs);
        if (port_out) {
                *port_out = port;
        }
        if (epm_tower_floor_at(twr->TowerOctetString, twr->TowerLength,
                               4, &lhs, &lh, &rhs, &rh)) {
                return -1;
        }
        if (lh < 1 || lhs[0] != EPM_PROTOCOL_IP || rh < 4) {
                return -1;
        }
        if (inet_ntop(AF_INET, rhs, ipbuf, sizeof(ipbuf)) == NULL) {
                return -1;
        }
        if (ipv4_out) {
                *ipv4_out = strdup(ipbuf);
                if (*ipv4_out == NULL) {
                        return -1;
                }
        }
        return 0;
}

int
dcerpc_epm_tower_get_ncacn_ip_tcp(const struct epm_twr_t *twr,
                                  char **ipv4_out, uint16_t *port_out)
{
        return epm_tower_get_port(twr, EPM_PROTOCOL_NCACN, EPM_PROTOCOL_TCP,
                                  ipv4_out, port_out);
}

int
dcerpc_epm_tower_get_ncacn_http(const struct epm_twr_t *twr,
                                char **ipv4_out, uint16_t *port_out)
{
        return epm_tower_get_port(twr, EPM_PROTOCOL_NCACN, EPM_PROTOCOL_HTTP,
                                  ipv4_out, port_out);
}

int
dcerpc_epm_tower_get_ncacn_onc_xdr(const struct epm_twr_t *twr,
                                   uint32_t *program_out,
                                   char **ipv4_out, uint16_t *port_out)
{
        const uint8_t *lhs, *rhs;
        uint16_t lh, rh;

        if (twr == NULL || twr->TowerOctetString == NULL ||
            epm_tower_floor_at(twr->TowerOctetString, twr->TowerLength,
                               2, &lhs, &lh, &rhs, &rh) || rh != 4) {
                return -1;
        }
        if (epm_tower_get_port(twr, EPM_PROTOCOL_ONC_RPC, EPM_PROTOCOL_TCP,
                               ipv4_out, port_out)) {
                return -1;
        }
        if (program_out) {
                *program_out = epm_get_be32(rhs);
        }
        return 0;
}

/*
 * A floor: the lengths and bytes of its left and right side. Returns what
 * follows it.
 */
static uint8_t *
epm_put_floor(uint8_t *p, const uint8_t *lhs, uint8_t lhs_len, uint8_t rhs_len)
{
        *p++ = lhs_len;
        *p++ = 0;
        memcpy(p, lhs, lhs_len);
        p += lhs_len;
        *p++ = rhs_len;
        *p++ = 0;
        memset(p, 0, rhs_len);
        return p + rhs_len;
}

/* The floor of an interface or transfer syntax */
static uint8_t *
epm_put_syntax_floor(uint8_t *p, const p_syntax_id_t *s)
{
        uint8_t lhs[19];

        lhs[0] = EPM_PROTOCOL_UUID;
        lhs[1] = (uint8_t)s->uuid.v1;
        lhs[2] = (uint8_t)(s->uuid.v1 >> 8);
        lhs[3] = (uint8_t)(s->uuid.v1 >> 16);
        lhs[4] = (uint8_t)(s->uuid.v1 >> 24);
        lhs[5] = (uint8_t)s->uuid.v2;
        lhs[6] = (uint8_t)(s->uuid.v2 >> 8);
        lhs[7] = (uint8_t)s->uuid.v3;
        lhs[8] = (uint8_t)(s->uuid.v3 >> 8);
        memcpy(lhs + 9, s->uuid.v4, 8);
        lhs[17] = (uint8_t)s->vers;
        lhs[18] = (uint8_t)(s->vers >> 8);
        p = epm_put_floor(p, lhs, sizeof(lhs), 2);
        p[-2] = (uint8_t)s->vers_minor;
        p[-1] = (uint8_t)(s->vers_minor >> 8);
        return p;
}

void
dcerpc_epm_tcp_tower(const p_syntax_id_t *interface,
                     uint8_t tower[DCERPC_EPM_TCP_TOWER_LEN])
{
        static const uint8_t protocols[3] = {
                EPM_PROTOCOL_NCACN, EPM_PROTOCOL_TCP, EPM_PROTOCOL_IP
        };
        uint8_t *p = tower;

        *p++ = 5;
        *p++ = 0;
        p = epm_put_syntax_floor(p, interface);
        /* The endpoint does not depend on it, and any server knows NDR32 */
        p = epm_put_syntax_floor(p, &ndr32_syntax);
        /* Minor version, port and address: any */
        p = epm_put_floor(p, &protocols[0], 1, 2);
        p = epm_put_floor(p, &protocols[1], 1, 2);
        epm_put_floor(p, &protocols[2], 1, 4);
}
