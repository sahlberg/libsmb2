/* -*-  mode:c; tab-width:8; c-basic-offset:8; indent-tabs-mode:nil;  -*- */
/*
   Copyright (C) 2026 by Ronnie Sahlberg <ronniesahlberg@gmail.com>

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/

/*
 * Kerberos in the server runtime (dcerpc_server_set_kerberos()), without a
 * KDC: like gss-rpc-test this program provides the gss_*() calls libdcerpc
 * makes, here those of the server, and plays the client. The stand-in
 * mechanism has tokens "AP-REQ", "AP-REP" and "AP-REP2"; sealing is an XOR,
 * and a message token has a sequence number and a checksum of all that is
 * signed.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <gssapi/gssapi.h>
#include <gssapi/gssapi_ext.h>

#include <dcerpc/dcerpc.h>
#include <dcerpc/server.h>

static int failures;

#define CHECK(cond) do {                                                \
                if (!(cond)) {                                          \
                        printf("  FAIL %s:%d: %s\n", __FILE__,          \
                               __LINE__, #cond);                        \
                        failures++;                                     \
                }                                                       \
        } while (0)

/* --------------------------------------------- the stand-in GSS-API */

#define TOKEN_LEN 20
#define SEAL_XOR 0x5a

static gss_OID_desc krb5 = { 9, "\x2a\x86\x48\x86\xf7\x12\x01\x02\x02" };
static gss_OID_desc spnego = { 6, "\x2b\x06\x01\x05\x05\x02" };
static gss_OID mech_used;
static OM_uint32 withheld;      /* flags the client did not ask for */
static int no_local_user;
static uint32_t in_seq, out_seq;        /* the server's */
static int fake;

static uint32_t
sum(uint32_t s, const void *buf, size_t len)
{
        const uint8_t *p = buf;

        while (len--) {
                s = (s << 5) + s + *p++;
        }
        return s;
}

static void
make_token(uint8_t *t, uint32_t seq, uint32_t s)
{
        memset(t, 0, TOKEN_LEN);
        memcpy(t + 4, &seq, 4);
        memcpy(t + 8, &s, 4);
}

static OM_uint32
give(gss_buffer_t buf, const char *str)
{
        buf->value = strdup(str);
        buf->length = strlen(str);
        return GSS_S_COMPLETE;
}

OM_uint32
gss_accept_sec_context(OM_uint32 *min, gss_ctx_id_t *ctx,
                       gss_cred_id_t cred _U_, gss_buffer_t in,
                       gss_channel_bindings_t cb _U_, gss_name_t *name,
                       gss_OID *mech, gss_buffer_t out, OM_uint32 *flags,
                       OM_uint32 *time _U_, gss_cred_id_t *deleg _U_)
{
        const char *want = *ctx == GSS_C_NO_CONTEXT ? "AP-REQ" : "AP-REP2";
        int first = *ctx == GSS_C_NO_CONTEXT;

        *min = 0;
        if (in->length != strlen(want) ||
            memcmp(in->value, want, in->length)) {
                return GSS_S_DEFECTIVE_TOKEN;
        }
        *ctx = (gss_ctx_id_t)&fake;
        if (first) {
                give(out, "AP-REP");
                return GSS_S_CONTINUE_NEEDED;
        }
        *name = (gss_name_t)&fake;
        *mech = mech_used;
        *flags = (GSS_C_MUTUAL_FLAG | GSS_C_REPLAY_FLAG |
                  GSS_C_SEQUENCE_FLAG | GSS_C_INTEG_FLAG | GSS_C_CONF_FLAG |
                  GSS_C_DCE_STYLE) & ~withheld;
        return GSS_S_COMPLETE;
}

OM_uint32
gss_display_name(OM_uint32 *min, gss_name_t name _U_, gss_buffer_t out,
                 gss_OID *type _U_)
{
        *min = 0;
        return give(out, "alice@REALM");
}

OM_uint32
gss_localname(OM_uint32 *min, const gss_name_t name _U_,
              gss_const_OID mech _U_, gss_buffer_t out)
{
        *min = 0;
        return no_local_user ? GSS_S_UNAVAILABLE : give(out, "alice");
}

OM_uint32
gss_release_name(OM_uint32 *min, gss_name_t *name)
{
        *min = 0;
        *name = GSS_C_NO_NAME;
        return GSS_S_COMPLETE;
}

OM_uint32
gss_release_buffer(OM_uint32 *min, gss_buffer_t buf)
{
        *min = 0;
        free(buf->value);
        buf->value = NULL;
        buf->length = 0;
        return GSS_S_COMPLETE;
}

OM_uint32
gss_delete_sec_context(OM_uint32 *min, gss_ctx_id_t *ctx,
                       gss_buffer_t out _U_)
{
        *min = 0;
        *ctx = GSS_C_NO_CONTEXT;
        return GSS_S_COMPLETE;
}

OM_uint32
gss_display_status(OM_uint32 *min, OM_uint32 status _U_, int type _U_,
                   gss_OID mech _U_, OM_uint32 *more, gss_buffer_t out)
{
        *min = 0;
        *more = 0;
        return give(out, "status");
}

OM_uint32
gss_wrap_iov_length(OM_uint32 *min, gss_ctx_id_t ctx _U_, int conf _U_,
                    gss_qop_t qop _U_, int *state _U_,
                    gss_iov_buffer_desc *iov, int n _U_)
{
        *min = 0;
        iov[0].buffer.length = TOKEN_LEN;
        return GSS_S_COMPLETE;
}

OM_uint32
gss_get_mic_iov_length(OM_uint32 *min, gss_ctx_id_t ctx _U_,
                       gss_qop_t qop _U_, gss_iov_buffer_desc *iov,
                       int n _U_)
{
        *min = 0;
        iov[0].buffer.length = TOKEN_LEN;
        return GSS_S_COMPLETE;
}

static void
xor(uint8_t *p, size_t len)
{
        while (len--) {
                *p++ ^= SEAL_XOR;
        }
}

OM_uint32
gss_wrap_iov(OM_uint32 *min, gss_ctx_id_t ctx _U_, int conf _U_,
             gss_qop_t qop _U_, int *state, gss_iov_buffer_desc *iov, int n)
{
        uint32_t s = 1;
        int i;

        *min = 0;
        for (i = 1; i < n; i++) {
                s = sum(s, iov[i].buffer.value, iov[i].buffer.length);
                if (iov[i].type == GSS_IOV_BUFFER_TYPE_DATA) {
                        xor(iov[i].buffer.value, iov[i].buffer.length);
                }
        }
        make_token(iov[0].buffer.value, out_seq++, s);
        *state = 1;
        return GSS_S_COMPLETE;
}

OM_uint32
gss_unwrap_iov(OM_uint32 *min, gss_ctx_id_t ctx _U_, int *state,
               gss_qop_t *qop _U_, gss_iov_buffer_desc *iov, int n)
{
        uint8_t want[TOKEN_LEN];
        uint32_t s = 1;
        int i;

        *min = 0;
        for (i = 1; i < n; i++) {
                if (iov[i].type == GSS_IOV_BUFFER_TYPE_DATA) {
                        xor(iov[i].buffer.value, iov[i].buffer.length);
                }
                s = sum(s, iov[i].buffer.value, iov[i].buffer.length);
        }
        make_token(want, in_seq++, s);
        *state = 1;
        return iov[0].buffer.length == TOKEN_LEN &&
                !memcmp(want, iov[0].buffer.value, TOKEN_LEN) ?
                GSS_S_COMPLETE : GSS_S_BAD_SIG;
}

OM_uint32
gss_get_mic(OM_uint32 *min, gss_ctx_id_t ctx _U_, gss_qop_t qop _U_,
            gss_buffer_t msg, gss_buffer_t mic)
{
        *min = 0;
        mic->value = malloc(TOKEN_LEN);
        mic->length = TOKEN_LEN;
        make_token(mic->value, out_seq++, sum(1, msg->value, msg->length));
        return GSS_S_COMPLETE;
}

OM_uint32
gss_verify_mic(OM_uint32 *min, gss_ctx_id_t ctx _U_, gss_buffer_t msg,
               gss_buffer_t mic, gss_qop_t *qop _U_)
{
        uint8_t want[TOKEN_LEN];

        *min = 0;
        make_token(want, in_seq++, sum(1, msg->value, msg->length));
        return mic->length == TOKEN_LEN &&
                !memcmp(want, mic->value, TOKEN_LEN) ?
                GSS_S_COMPLETE : GSS_S_BAD_SIG;
}

/* ------------------------------------------------------- the server */

static p_syntax_id_t test_syntax = {
        { 0x11223344, 0x5566, 0x7788,
          { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00 } }, 1, 0
};

static struct dcerpc_server *srv;
static struct dcerpc_server_pipe *conn;
static int num_calls, num_authorized;
static uint32_t deny;
static char client[64];

/* The reply is the request */
static int
echo(struct dcerpc_server_call *call, void *private_data _U_)
{
        size_t len;
        const uint8_t *stub = dcerpc_server_call_stub(call, &len);

        num_calls++;
        return dcerpc_server_call_reply(call, stub, len);
}

static uint32_t
authorize(struct dcerpc_server_pipe *pipe, void *private_data _U_)
{
        const char *p = dcerpc_server_pipe_get_principal(pipe);
        const char *u = dcerpc_server_pipe_get_local_user(pipe);

        num_authorized++;
        snprintf(client, sizeof(client), "%s %s", p ? p : "-", u ? u : "-");
        return deny;
}

/* ------------------------------------------------------- the client */

static uint32_t cl_seq, cl_reply_seq;
static uint8_t cl_level;
static int cl_hsign;

static void
put16(uint8_t *b, size_t v)
{
        b[0] = (uint8_t)v;
        b[1] = (uint8_t)(v >> 8);
}

static uint16_t
get16(const uint8_t *b)
{
        return (uint16_t)(b[0] | (b[1] << 8));
}

static void
put_header(uint8_t *b, uint8_t type, uint8_t flags, size_t len,
           size_t auth_len)
{
        memset(b, 0, 16);
        b[0] = 5;
        b[2] = type;
        b[3] = flags;
        b[4] = 0x10;
        put16(b + 8, len);
        put16(b + 10, auth_len);
        b[12] = 1;
}

static size_t
put_trailer(uint8_t *b, size_t o, uint8_t type, uint8_t pad,
            const void *token, size_t token_len)
{
        memset(b + o, 0, 8);
        b[o] = type;
        b[o + 1] = cl_level;
        b[o + 2] = pad;
        b[o + 4] = 79;
        memcpy(b + o + 8, token, token_len);
        return o + 8 + token_len;
}

/* A new connection, and a BIND or ALTER_CONTEXT on it */
static int
send_bind(uint8_t ptype, uint8_t auth_type, const char *token)
{
        static const uint8_t ctx[44] = {
                0, 0, 1, 0,
                0x44, 0x33, 0x22, 0x11, 0x66, 0x55, 0x88, 0x77,
                0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 1, 0, 0, 0,
                0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11,
                0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60, 2, 0, 0, 0
        };
        uint8_t b[256];
        size_t o = 28 + sizeof(ctx);

        memset(b, 0, sizeof(b));
        put16(b + 16, 1432);
        put16(b + 18, 1432);
        b[24] = 1;
        memcpy(b + 28, ctx, sizeof(ctx));
        if (token) {
                o = put_trailer(b, o, auth_type, 0, token, strlen(token));
        }
        put_header(b, ptype, 3 | (cl_hsign ? 4 : 0), o,
                   token ? strlen(token) : 0);
        return dcerpc_server_pipe_write(conn, b, o);
}

static int
send_auth3(const char *token)
{
        uint8_t b[64];
        size_t o;

        memset(b, 0, sizeof(b));
        o = put_trailer(b, 20, DCERPC_AUTH_TYPE_KERBEROS, 0, token,
                        strlen(token));
        put_header(b, 16, 3, o, strlen(token));
        return dcerpc_server_pipe_write(conn, b, o);
}

/* corrupt: the offset of a byte to change, or -1 */
static int
send_request(uint8_t flags, const uint8_t *stub, size_t len, int corrupt)
{
        uint8_t b[2048], token[TOKEN_LEN] = { 0 };
        size_t pad = (16 - len % 16) % 16, end = 24 + len + pad, total;

        memset(b, 0, sizeof(b));
        memcpy(b + 24, stub, len);
        total = put_trailer(b, end, DCERPC_AUTH_TYPE_KERBEROS, (uint8_t)pad,
                            token, TOKEN_LEN);
        put_header(b, 0, flags, total, TOKEN_LEN);
        make_token(b + end + 8, cl_seq++, cl_hsign ? sum(1, b, end + 8) :
                   sum(1, b + 24, len + pad));
        if (cl_level == DCERPC_AUTH_LEVEL_PRIVACY) {
                xor(b + 24, len + pad);
        }
        if (corrupt >= 0) {
                b[corrupt] ^= 1;
        }
        return dcerpc_server_pipe_write(conn, b, total);
}

static int
send_plain_request(void)
{
        uint8_t b[32];

        memset(b, 0, sizeof(b));
        put_header(b, 0, 3, sizeof(b), 0);
        return dcerpc_server_pipe_write(conn, b, sizeof(b));
}

static size_t
receive(uint8_t *b, size_t max)
{
        int more;
        size_t len;

        memset(b, 0, max);
        len = dcerpc_server_pipe_read(conn, b, max, &more);
        CHECK(!more && (len == 0 || get16(b + 8) == len));
        return len;
}

/* The next reply PDU, whose protection must be right: its data */
static size_t
receive_protected(uint8_t *b, size_t max, uint8_t type, uint8_t *data)
{
        uint8_t want[TOKEN_LEN];
        size_t len = receive(b, max), end;

        CHECK(len > 24 + 8 + TOKEN_LEN && len <= 1432 && b[2] == type);
        CHECK(get16(b + 10) == TOKEN_LEN);
        end = len - TOKEN_LEN - 8;
        CHECK((end - 24) % 16 == 0 && b[end] == DCERPC_AUTH_TYPE_KERBEROS &&
              b[end + 1] == cl_level && b[end + 2] < 16 && b[end + 4] == 79);
        if (cl_level == DCERPC_AUTH_LEVEL_PRIVACY) {
                xor(b + 24, end - 24);
        }
        make_token(want, cl_reply_seq++, cl_hsign ? sum(1, b, end + 8) :
                   sum(1, b + 24, end - 24));
        CHECK(!memcmp(want, b + end + 8, TOKEN_LEN));
        len = end - 24 - b[end + 2];
        memcpy(data, b + 24, len);
        return len;
}

static void
connect_to(uint8_t level, int hsign)
{
        dcerpc_server_pipe_destroy(conn);
        conn = dcerpc_server_pipe_create(srv, NULL);
        cl_level = level;
        cl_hsign = hsign;
        cl_seq = cl_reply_seq = in_seq = out_seq = 0;
        num_calls = num_authorized = 0;
        deny = 0;
        withheld = 0;
        no_local_user = 0;
        mech_used = &krb5;
        client[0] = '\0';
}

/* A connection of a client that has authenticated */
static void
connect_auth(uint8_t level, int hsign)
{
        uint8_t b[2048];
        size_t len;

        connect_to(level, hsign);
        CHECK(send_bind(11, DCERPC_AUTH_TYPE_KERBEROS, "AP-REQ") == 0);
        len = receive(b, sizeof(b));
        CHECK(b[2] == 12 && get16(b + 10) == 6 &&
              !memcmp(b + len - 6, "AP-REP", 6));
        CHECK(b[len - 14] == DCERPC_AUTH_TYPE_KERBEROS &&
              b[len - 13] == level && b[len - 10] == 79);
        CHECK(!!(b[3] & 4) == hsign);
        CHECK(send_auth3("AP-REP2") == 0);
        CHECK(receive(b, sizeof(b)) == 0);
}

static void
check_fault(uint32_t status, int protected)
{
        uint8_t b[2048], data[2048];

        if (protected) {
                CHECK(receive_protected(b, sizeof(b), 3, data) == 8);
        } else {
                CHECK(receive(b, sizeof(b)) == 32 && b[2] == 3);
                memcpy(data, b + 24, 8);
        }
        CHECK(data[0] == status && data[1] == 0);
}

static void
test_calls(uint8_t level, int hsign)
{
        uint8_t stub[5000], b[2048], got[6000];
        size_t len = 0, off, n;
        int frags = 0;

        printf("calls: level %d, header signing %d\n", level, hsign);
        for (off = 0; off < sizeof(stub); off++) {
                stub[off] = (uint8_t)(off * 7 + off / 256);
        }
        connect_auth(level, hsign);
        CHECK(send_request(3, stub, 21, -1) == 0);
        CHECK(receive_protected(b, sizeof(b), 2, got) == 21 &&
              !memcmp(got, stub, 21));
        CHECK(!strcmp(client, "alice@REALM alice"));

        /* fragments both ways */
        for (off = 0; off < sizeof(stub); off += n) {
                n = sizeof(stub) - off < 1024 ? sizeof(stub) - off : 1024;
                CHECK(send_request((off ? 0 : 1) |
                                   (off + n == sizeof(stub) ? 2 : 0),
                                   stub + off, n, -1) == 0);
        }
        do {
                len += receive_protected(b, sizeof(b), 2, got + len);
                frags++;
        } while (!(b[3] & 2) && frags < 6);
        CHECK(frags == 4 && len == sizeof(stub) && !memcmp(got, stub, len));
        CHECK(num_calls == 2 && num_authorized == 2);

        deny = DCERPC_FAULT_ACCESS_DENIED;
        CHECK(send_request(3, stub, 16, -1) == 0);
        check_fault(5, 1);
        CHECK(num_calls == 2);
}

static void
test_bad_requests(uint8_t level)
{
        /* in the header, the stub, the padding, sec_trailer and token */
        static const int corrupt[] = { 22, 24, 50, 58, 57, 60, 68 };
        uint8_t stub[20] = { 0 };
        size_t i;

        printf("requests that are not the client's: level %d\n", level);
        for (i = 0; i < sizeof(corrupt) / sizeof(corrupt[0]); i++) {
                connect_auth(level, 1);
                CHECK(send_request(3, stub, 20, corrupt[i]) == -1);
                CHECK(!dcerpc_server_pipe_has_output(conn));
                CHECK(num_calls == 0 && num_authorized == 0);
        }
        connect_auth(level, 1);
        CHECK(send_plain_request() == -1);
        CHECK(num_calls == 0);

        /* a replay */
        connect_auth(level, 1);
        CHECK(send_request(3, stub, 20, -1) == 0);
        cl_seq = 0;
        CHECK(send_request(3, stub, 20, -1) == -1);
        CHECK(num_calls == 1);
}

static void
test_bad_auth(void)
{
        uint8_t b[2048], stub[20] = { 0 };

        printf("authentication that fails\n");
        connect_to(DCERPC_AUTH_LEVEL_PRIVACY, 1);
        CHECK(send_bind(11, DCERPC_AUTH_TYPE_KERBEROS, "garbage") == 0);
        CHECK(receive(b, sizeof(b)) == 24 && b[2] == 13 && b[16] == 9);
        CHECK(send_plain_request() == 0);
        check_fault(5, 0);
        CHECK(send_bind(11, 0, NULL) == -1);

        /* NTLM, and a level without integrity */
        connect_to(DCERPC_AUTH_LEVEL_PRIVACY, 1);
        CHECK(send_bind(11, 10, "NTLMSSP") == 0);
        CHECK(receive(b, sizeof(b)) == 24 && b[2] == 13 && b[16] == 8);
        connect_to(2, 1);
        CHECK(send_bind(11, DCERPC_AUTH_TYPE_KERBEROS, "AP-REQ") == 0);
        CHECK(receive(b, sizeof(b)) == 24 && b[2] == 13 && b[16] == 8);

        /* a call before the AUTH3 */
        connect_to(DCERPC_AUTH_LEVEL_PRIVACY, 1);
        CHECK(send_bind(11, DCERPC_AUTH_TYPE_KERBEROS, "AP-REQ") == 0);
        receive(b, sizeof(b));
        CHECK(send_plain_request() == 0);
        check_fault(5, 0);

        /* an AUTH3 that is no good, and one that comes too late */
        CHECK(send_auth3("garbage") == 0);
        CHECK(send_request(3, stub, 20, -1) == 0);
        check_fault(5, 0);
        CHECK(send_auth3("AP-REP2") == 0);
        CHECK(send_request(3, stub, 20, -1) == 0);
        check_fault(5, 0);

        /* another mechanism than Kerberos, no protection against replay */
        connect_auth(DCERPC_AUTH_LEVEL_PRIVACY, 1);
        connect_to(DCERPC_AUTH_LEVEL_PRIVACY, 1);
        mech_used = &spnego;
        CHECK(send_bind(11, DCERPC_AUTH_TYPE_KERBEROS, "AP-REQ") == 0);
        receive(b, sizeof(b));
        CHECK(send_auth3("AP-REP2") == 0);
        CHECK(send_request(3, stub, 20, -1) == 0);
        check_fault(5, 0);
        connect_to(DCERPC_AUTH_LEVEL_PRIVACY, 1);
        withheld = GSS_C_REPLAY_FLAG;
        CHECK(send_bind(11, DCERPC_AUTH_TYPE_KERBEROS, "AP-REQ") == 0);
        receive(b, sizeof(b));
        CHECK(send_auth3("AP-REP2") == 0);
        CHECK(send_request(3, stub, 20, -1) == 0);
        check_fault(5, 0);
        CHECK(num_calls == 0 && num_authorized == 0);
}

static void
test_identity(void)
{
        uint8_t b[2048], stub[20] = { 0 };

        printf("who the client is\n");
        connect_to(DCERPC_AUTH_LEVEL_PRIVACY, 1);
        CHECK(send_bind(11, 0, NULL) == 0);
        CHECK(receive(b, sizeof(b)) > 0 && b[2] == 12 && get16(b + 10) == 0);
        CHECK(send_plain_request() == 0);
        CHECK(receive(b, sizeof(b)) == 32 && b[2] == 2);
        CHECK(!strcmp(client, "- -") && num_calls == 1);
        deny = DCERPC_FAULT_ACCESS_DENIED;
        CHECK(send_plain_request() == 0);
        check_fault(5, 0);
        CHECK(num_calls == 1);
        /* it does not change on a connection */
        CHECK(send_auth3("AP-REP2") == 0);
        deny = 0;
        CHECK(send_plain_request() == 0);
        CHECK(!strcmp(client, "- -"));
        CHECK(send_bind(11, DCERPC_AUTH_TYPE_KERBEROS, "AP-REQ") == -1);

        connect_auth(DCERPC_AUTH_LEVEL_PRIVACY, 1);
        CHECK(send_bind(14, DCERPC_AUTH_TYPE_KERBEROS, "AP-REQ") == -1);
        connect_auth(DCERPC_AUTH_LEVEL_PRIVACY, 1);
        CHECK(send_bind(14, 0, NULL) == 0);
        CHECK(receive(b, sizeof(b)) > 0 && b[2] == 15);
        CHECK(send_bind(11, 0, NULL) == -1);

        connect_to(DCERPC_AUTH_LEVEL_PRIVACY, 1);
        no_local_user = 1;
        CHECK(send_bind(11, DCERPC_AUTH_TYPE_KERBEROS, "AP-REQ") == 0);
        receive(b, sizeof(b));
        CHECK(send_auth3("AP-REP2") == 0);
        CHECK(send_request(3, stub, 20, -1) == 0);
        CHECK(!strcmp(client, "alice@REALM -"));
}

int
main(void)
{
        srv = dcerpc_server_create("test");
        CHECK(dcerpc_server_add_raw_interface(srv, &test_syntax, echo, NULL,
                                              DCERPC_SERVER_ALL_NDR) == 0);
        CHECK(dcerpc_server_set_kerberos(srv) == 0);
        dcerpc_server_set_authorize(srv, authorize, NULL);

        test_calls(DCERPC_AUTH_LEVEL_PRIVACY, 1);
        test_calls(DCERPC_AUTH_LEVEL_INTEGRITY, 1);
        test_calls(DCERPC_AUTH_LEVEL_PRIVACY, 0);
        test_calls(DCERPC_AUTH_LEVEL_INTEGRITY, 0);
        test_bad_requests(DCERPC_AUTH_LEVEL_PRIVACY);
        test_bad_requests(DCERPC_AUTH_LEVEL_INTEGRITY);
        test_bad_auth();
        test_identity();

        dcerpc_server_pipe_destroy(conn);
        dcerpc_server_destroy(srv);
        if (failures) {
                printf("%d failures\n", failures);
                return 1;
        }
        return 0;
}
