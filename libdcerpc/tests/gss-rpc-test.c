/* -*-  mode:c; tab-width:8; c-basic-offset:8; indent-tabs-mode:nil;  -*- */
/*
   Copyright (C) 2026 by Ronnie Sahlberg <ronniesahlberg@gmail.com>

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/

/*
 * Kerberos over the RPC layer, without a KDC: the test provides the
 * gss_*() calls libdcerpc makes (it is linked with
 * --allow-multiple-definition) and plays the server on the loopback
 * interface. The stand-in mechanism has tokens "AP-REQ", "AP-REP" and
 * "AP-REP2"; sealing is an XOR, and a message token has the sequence
 * number and a checksum of all that is signed. So what is checked is what
 * libdcerpc does: the PDUs, what is signed and what is sealed, and that
 * nothing unauthenticated is accepted. Windows Server 2016 accepted
 * requests built this way with the real mechanism, and its replies
 * verified.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <gssapi/gssapi.h>
#include <gssapi/gssapi_ext.h>

#include <dcerpc/dcerpc.h>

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

static OM_uint32 withheld;      /* flags not to grant */
static uint32_t client_seq, server_seq;
static char target_name[128], principal_name[128], password[128];
static int fake;                /* something to point handles at */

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
make_token(uint8_t *t, char kind, uint32_t seq, uint32_t s)
{
        memset(t, 0, TOKEN_LEN);
        t[0] = (uint8_t)kind;
        memcpy(t + 4, &seq, 4);
        memcpy(t + 8, &s, 4);
}

OM_uint32
gss_import_name(OM_uint32 *min, gss_buffer_t buf, gss_OID type,
                gss_name_t *name)
{
        char *to = type == GSS_C_NT_USER_NAME ? principal_name : target_name;

        *min = 0;
        snprintf(to, 128, "%.*s", (int)buf->length, (char *)buf->value);
        *name = (gss_name_t)&fake;
        return GSS_S_COMPLETE;
}

OM_uint32
gss_release_name(OM_uint32 *min, gss_name_t *name)
{
        *min = 0;
        *name = GSS_C_NO_NAME;
        return GSS_S_COMPLETE;
}

OM_uint32
gss_acquire_cred_with_password(OM_uint32 *min, const gss_name_t name _U_,
                               const gss_buffer_t pw, OM_uint32 time _U_,
                               const gss_OID_set mechs _U_,
                               gss_cred_usage_t usage _U_,
                               gss_cred_id_t *cred, gss_OID_set *actual _U_,
                               OM_uint32 *rec _U_)
{
        *min = 0;
        snprintf(password, sizeof(password), "%.*s", (int)pw->length,
                 (char *)pw->value);
        *cred = (gss_cred_id_t)&fake;
        return GSS_S_COMPLETE;
}

OM_uint32
gss_release_cred(OM_uint32 *min, gss_cred_id_t *cred)
{
        *min = 0;
        *cred = GSS_C_NO_CREDENTIAL;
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
gss_init_sec_context(OM_uint32 *min, gss_cred_id_t cred _U_,
                     gss_ctx_id_t *ctx, gss_name_t target _U_,
                     gss_OID mech _U_, OM_uint32 flags, OM_uint32 time _U_,
                     gss_channel_bindings_t cb _U_, gss_buffer_t in,
                     gss_OID *actual _U_, gss_buffer_t out, OM_uint32 *ret,
                     OM_uint32 *rec _U_)
{
        const char *token = in ? "AP-REP2" : "AP-REQ";

        *min = 0;
        CHECK((flags & (GSS_C_MUTUAL_FLAG | GSS_C_DCE_STYLE |
                        GSS_C_INTEG_FLAG)) ==
              (GSS_C_MUTUAL_FLAG | GSS_C_DCE_STYLE | GSS_C_INTEG_FLAG));
        if (in && (in->length != 6 || memcmp(in->value, "AP-REP", 6))) {
                return GSS_S_DEFECTIVE_TOKEN;
        }
        *ctx = (gss_ctx_id_t)&fake;
        out->value = strdup(token);
        out->length = strlen(token);
        *ret = flags & ~withheld;
        return in ? GSS_S_COMPLETE : GSS_S_CONTINUE_NEEDED;
}

OM_uint32
gss_display_status(OM_uint32 *min, OM_uint32 status, int type _U_,
                   gss_OID mech _U_, OM_uint32 *more, gss_buffer_t out)
{
        char text[32];

        *min = 0;
        *more = 0;
        snprintf(text, sizeof(text), "status %x", status);
        out->value = strdup(text);
        out->length = strlen(text);
        return GSS_S_COMPLETE;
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

/* Sign over the plaintext of all buffers, then seal the DATA */
OM_uint32
gss_wrap_iov(OM_uint32 *min, gss_ctx_id_t ctx _U_, int conf,
             gss_qop_t qop _U_, int *state, gss_iov_buffer_desc *iov, int n)
{
        uint32_t s = 1;
        size_t j;
        int i;

        *min = 0;
        CHECK(conf && iov[0].type == GSS_IOV_BUFFER_TYPE_HEADER);
        for (i = 1; i < n; i++) {
                uint8_t *p = iov[i].buffer.value;

                s = sum(s, p, iov[i].buffer.length);
                if (iov[i].type == GSS_IOV_BUFFER_TYPE_DATA) {
                        for (j = 0; j < iov[i].buffer.length; j++) {
                                p[j] ^= SEAL_XOR;
                        }
                }
        }
        make_token(iov[0].buffer.value, 'S', client_seq++, s);
        *state = 1;
        return GSS_S_COMPLETE;
}

OM_uint32
gss_unwrap_iov(OM_uint32 *min, gss_ctx_id_t ctx _U_, int *state,
               gss_qop_t *qop _U_, gss_iov_buffer_desc *iov, int n)
{
        uint8_t want[TOKEN_LEN];
        uint32_t s = 1;
        size_t j;
        int i;

        *min = 0;
        for (i = 1; i < n; i++) {
                uint8_t *p = iov[i].buffer.value;

                if (iov[i].type == GSS_IOV_BUFFER_TYPE_DATA) {
                        for (j = 0; j < iov[i].buffer.length; j++) {
                                p[j] ^= SEAL_XOR;
                        }
                }
                s = sum(s, p, iov[i].buffer.length);
        }
        make_token(want, 's', server_seq, s);
        if (iov[0].buffer.length != TOKEN_LEN ||
            memcmp(want, iov[0].buffer.value, TOKEN_LEN)) {
                return GSS_S_BAD_SIG;
        }
        server_seq++;
        *state = 1;
        return GSS_S_COMPLETE;
}

OM_uint32
gss_get_mic(OM_uint32 *min, gss_ctx_id_t ctx _U_, gss_qop_t qop _U_,
            gss_buffer_t msg, gss_buffer_t mic)
{
        *min = 0;
        mic->value = malloc(TOKEN_LEN);
        mic->length = TOKEN_LEN;
        make_token(mic->value, 'M', client_seq++,
                   sum(1, msg->value, msg->length));
        return GSS_S_COMPLETE;
}

OM_uint32
gss_verify_mic(OM_uint32 *min, gss_ctx_id_t ctx _U_, gss_buffer_t msg,
               gss_buffer_t mic, gss_qop_t *qop _U_)
{
        uint8_t want[TOKEN_LEN];

        *min = 0;
        make_token(want, 'm', server_seq, sum(1, msg->value, msg->length));
        if (mic->length != TOKEN_LEN ||
            memcmp(want, mic->value, TOKEN_LEN)) {
                return GSS_S_BAD_SIG;
        }
        server_seq++;
        return GSS_S_COMPLETE;
}

/* ------------------------------------------------------- the server */

static p_syntax_id_t test_syntax = {
        { 0x11223344, 0x5566, 0x7788,
          { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00 } }, 1, 0
};

static int listen_fd, conn = -1;
static uint16_t port;

static void
put16(uint8_t *b, uint16_t v)
{
        b[0] = (uint8_t)v;
        b[1] = (uint8_t)(v >> 8);
}

static uint16_t
get16(const uint8_t *b)
{
        return (uint16_t)(b[0] | (b[1] << 8));
}

/* The next PDU from the client: its length */
static size_t
server_recv(uint8_t *buf)
{
        size_t len = 0, want = 16;

        while (len < want) {
                ssize_t n = recv(conn, buf + len, want - len, 0);

                if (n <= 0) {
                        return 0;
                }
                len += n;
                if (len >= 16) {
                        want = get16(buf + 8);
                }
        }
        return len;
}

static void
put_header(uint8_t *b, uint8_t type, uint8_t flags, size_t len,
           size_t auth_len, uint32_t call_id)
{
        memset(b, 0, 16);
        b[0] = 5;
        b[2] = type;
        b[3] = flags;
        b[4] = 0x10;
        put16(b + 8, (uint16_t)len);
        put16(b + 10, (uint16_t)auth_len);
        b[12] = (uint8_t)call_id;
}

static size_t
put_trailer(uint8_t *b, size_t o, int level, int pad, const void *token,
            size_t token_len)
{
        memset(b + o, 0, 8);
        b[o] = DCERPC_AUTH_TYPE_KERBEROS;
        b[o + 1] = (uint8_t)level;
        b[o + 2] = (uint8_t)pad;
        b[o + 4] = 1;
        memcpy(b + o + 8, token, token_len);
        return o + 8 + token_len;
}

static void
send_bind_ack(int level, int hsign, const char *token)
{
        static const uint8_t ndr32[20] = {
                0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11,
                0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60,
                0x02, 0x00, 0x00, 0x00
        };
        uint8_t b[256];
        size_t o = 28 + 8 + 20;

        memset(b, 0, sizeof(b));
        put16(b + 16, 5840);
        put16(b + 18, 5840);
        b[28] = 1;
        memcpy(b + 36, ndr32, 20);
        if (token) {
                o = put_trailer(b, o, level, 0, token, strlen(token));
        }
        put_header(b, 12, 3 | (hsign ? 4 : 0), o, token ? strlen(token) : 0,
                   2);
        CHECK(send(conn, b, o, 0) == (ssize_t)o);
}

/* A RESPONSE fragment with len bytes of stub, protected for level */
static void
send_response(int level, int hsign, uint32_t call_id, uint8_t flags,
              const uint8_t *stub, size_t len, int corrupt)
{
        uint8_t b[4096], token[TOKEN_LEN];
        size_t pad = (16 - len % 16) % 16, i, end, total;
        uint32_t s;

        memset(token, 0, sizeof(token));
        memset(b, 0, sizeof(b));
        memcpy(b + 24, stub, len);
        end = 24 + len + pad;
        total = put_trailer(b, end, level, (int)pad, token, TOKEN_LEN);
        put_header(b, 2, flags, total, TOKEN_LEN, call_id);
        b[16] = (uint8_t)len;
        s = hsign ? sum(1, b, end + 8) : sum(1, b + 24, len + pad);
        make_token(b + end + 8, level == 6 ? 's' : 'm', server_seq, s);
        if (level == 6) {
                for (i = 24; i < end; i++) {
                        b[i] ^= SEAL_XOR;
                }
        }
        if (corrupt >= 0) {
                b[corrupt] ^= 1;
        }
        CHECK(send(conn, b, total, 0) == (ssize_t)total);
}

/* ------------------------------------------------------- the client */

static int cb_done, cb_status;
static uint8_t got[20];

static void
call_cb(struct dcerpc_context *dce, int status, void *data,
        void *cb_data _U_)
{
        cb_done++;
        cb_status = status;
        if (data) {
                dcerpc_free_data(dce, data);
        }
}

static int
stub_coder(char *name _U_, struct dcerpc_context *dce,
           struct dcerpc_pdu *pdu, struct dcerpc_iovec *iov, void *ptr)
{
        int i, n = ptr ? *(int *)ptr : 20;

        for (i = 0; i < n; i++) {
                uint8_t v = (uint8_t)(i * 7 + 1);

                if (dcerpc_uint8_coder("b", dce, pdu, iov, &v)) {
                        return -1;
                }
        }
        return 0;
}

static int
rep_coder(char *name _U_, struct dcerpc_context *dce,
          struct dcerpc_pdu *pdu, struct dcerpc_iovec *iov, void *ptr _U_)
{
        int i;

        for (i = 0; i < 20; i++) {
                if (dcerpc_uint8_coder("b", dce, pdu, iov, &got[i])) {
                        return -1;
                }
        }
        return 0;
}

/* Service the client until it called back, or has nothing to do */
static void
run(struct dcerpc_context *dce)
{
        int i;

        cb_done = 0;
        for (i = 0; i < 200 && !cb_done; i++) {
                struct pollfd pfd = { 0 };

                pfd.fd = dcerpc_get_fd(dce);
                pfd.events = (short)dcerpc_which_events(dce);
                if (poll(&pfd, 1, 20) == 0 && i > 2) {
                        break;
                }
                if (dcerpc_service(dce, pfd.revents) < 0) {
                        break;
                }
        }
}

/* The client's BIND, in b; the server is about to answer it */
static struct dcerpc_context *
open_client(int level, uint8_t *b, size_t *len)
{
        struct dcerpc_context *dce = dcerpc_create_context(NULL);

        client_seq = server_seq = 0;
        if (conn != -1) {
                close(conn);
        }
        CHECK(dcerpc_set_ndr(dce, 1) == 0);
        CHECK(dcerpc_set_kerberos(dce, level, "user@REALM", "secret",
                                  NULL) == 0);
        CHECK(dcerpc_connect_tcp_async(dce, "127.0.0.1", port, &test_syntax,
                                       call_cb, NULL) == 0);
        conn = accept(listen_fd, NULL, NULL);
        run(dce);
        *len = server_recv(b);
        return dce;
}

static struct dcerpc_context *
open_bound(int level, int hsign)
{
        struct dcerpc_context *dce;
        uint8_t b[65536];
        size_t len;

        dce = open_client(level, b, &len);
        send_bind_ack(level, hsign, "AP-REP");
        run(dce);
        CHECK(cb_done && cb_status == 0);
        return dce;
}

static int
start_call(struct dcerpc_context *dce, int *len)
{
        int rc = dcerpc_call_async(dce, 7, stub_coder, len, rep_coder, 8,
                                   call_cb, NULL);

        if (rc == 0) {
                run(dce);
                CHECK(cb_done == 0);
        }
        return rc;
}

/* -------------------------------------------------------- the tests */

static void
test_bind(void)
{
        static const uint8_t trailer[14] = {
                16, 6, 0, 0, 1, 0, 0, 0, 'A', 'P', '-', 'R', 'E', 'Q'
        };
        static const uint8_t auth3[35] = {
                5, 0, 16, 3, 0x10, 0, 0, 0, 35, 0, 7, 0, 2, 0, 0, 0,
                0, 0, 0, 0,
                16, 6, 0, 0, 1, 0, 0, 0,
                'A', 'P', '-', 'R', 'E', 'P', '2'
        };
        struct dcerpc_context *dce;
        uint8_t b[65536];
        size_t len;

        printf("BIND and AUTH3\n");
        dce = open_client(6, b, &len);
        CHECK(!strcmp(target_name, "host@127.0.0.1"));
        CHECK(!strcmp(principal_name, "user@REALM"));
        CHECK(!strcmp(password, "secret"));
        CHECK(b[2] == 11 && (b[3] & 4) && get16(b + 10) == 6);
        CHECK(len > 14 && !memcmp(b + len - 14, trailer, 14));
        send_bind_ack(6, 1, "AP-REP");
        run(dce);
        CHECK(cb_done && cb_status == 0);
        CHECK(start_call(dce, NULL) == 0);
        len = server_recv(b);
        CHECK(len == sizeof(auth3) && !memcmp(b, auth3, len));
        /* too late */
        CHECK(dcerpc_set_kerberos(dce, 6, NULL, NULL, NULL) == -EINVAL);
        dcerpc_destroy_context(dce);

        /* The server does not take it, proves nothing or too little */
        dce = open_client(6, b, &len);
        send_bind_ack(6, 1, NULL);
        run(dce);
        CHECK(cb_done && cb_status == -EACCES);
        CHECK(start_call(dce, NULL) == -EIO);
        dcerpc_destroy_context(dce);
        dce = open_client(6, b, &len);
        send_bind_ack(6, 1, "BADTOK");
        run(dce);
        CHECK(cb_done && cb_status == -EACCES);
        dcerpc_destroy_context(dce);
        dce = open_client(6, b, &len);
        send_bind_ack(5, 1, "AP-REP");
        run(dce);
        CHECK(cb_done && cb_status == -EACCES);
        dcerpc_destroy_context(dce);
        withheld = GSS_C_MUTUAL_FLAG;
        dce = open_client(6, b, &len);
        send_bind_ack(6, 1, "AP-REP");
        run(dce);
        CHECK(cb_done && cb_status == -EACCES);
        dcerpc_destroy_context(dce);
        withheld = 0;
}

static void
test_call(int level, int hsign)
{
        struct dcerpc_context *dce;
        uint8_t b[65536], stub[20], token[TOKEN_LEN];
        size_t len, i;
        uint32_t s;

        printf("call at level %d, header signing %s\n", level,
               hsign ? "on" : "off");
        dce = open_bound(level, hsign);
        CHECK(start_call(dce, NULL) == 0);
        server_recv(b);                 /* AUTH3 */
        len = server_recv(b);
        CHECK(len == 24 + 32 + 8 + TOKEN_LEN && b[2] == 0 &&
              get16(b + 10) == TOKEN_LEN);
        CHECK(b[56] == 16 && b[57] == level && b[58] == 12);
        if (level == 6) {
                CHECK(b[24] == (1 ^ SEAL_XOR));
                for (i = 24; i < 56; i++) {
                        b[i] ^= SEAL_XOR;
                }
        }
        CHECK(b[24] == 1 && b[25] == 8 && b[43] == 19 * 7 + 1);
        s = hsign ? sum(1, b, 64) : sum(1, b + 24, 32);
        make_token(token, level == 6 ? 'S' : 'M', 0, s);
        CHECK(!memcmp(b + 64, token, TOKEN_LEN));

        for (i = 0; i < 20; i++) {
                stub[i] = (uint8_t)(i + 100);
        }
        memset(got, 0, sizeof(got));
        send_response(level, hsign, 3, 3, stub, 20, -1);
        run(dce);
        CHECK(cb_done == 1 && cb_status == 0);
        CHECK(!memcmp(got, stub, 20));
        /* the next call uses the next sequence numbers */
        CHECK(start_call(dce, NULL) == 0);
        len = server_recv(b);
        CHECK(len == 84 && b[64 + 4] == 1);
        send_response(level, hsign, 4, 3, stub, 20, -1);
        run(dce);
        CHECK(cb_done == 1 && cb_status == 0);
        dcerpc_destroy_context(dce);
}

/* A request longer than a fragment: each one is protected */
static void
test_fragments(void)
{
        struct dcerpc_context *dce;
        uint8_t b[65536];
        size_t len, total = 0;
        int n = 20000, frags = 0;

        printf("fragmented request\n");
        dce = open_bound(6, 1);
        CHECK(start_call(dce, &n) == 0);
        server_recv(b);
        do {
                len = server_recv(b);
                CHECK(len > 0 && len <= 5840);
                if (len == 0) {
                        break;
                }
                CHECK(b[len - TOKEN_LEN] == 'S' &&
                      b[len - TOKEN_LEN + 4] == frags);
                total += len - 24 - 8 - TOKEN_LEN - b[len - TOKEN_LEN - 6];
                frags++;
        } while (!(b[3] & 2));
        CHECK(total == 20000 && frags == 4);
        dcerpc_destroy_context(dce);
}

/* Nothing but what the server protected is taken, and then it is over */
static void
test_refused(int level)
{
        /* stub, sec_trailer type, alloc_hint in the header, token */
        static const int corrupt[4] = { 30, 56, 16, 72 };
        struct dcerpc_context *dce;
        uint8_t b[65536], stub[20] = { 0 };
        int i;

        printf("tampered and unprotected replies at level %d\n", level);
        for (i = 0; i < 6; i++) {
                dce = open_bound(level, 1);
                CHECK(start_call(dce, NULL) == 0);
                server_recv(b);
                server_recv(b);
                if (i < 4) {
                        send_response(level, 1, 3, 3, stub, 20, corrupt[i]);
                } else if (i == 4) {
                        /* without a trailer */
                        memset(b, 0, 56);
                        put_header(b, 2, 3, 56, 0, 3);
                        CHECK(send(conn, b, 56, 0) == 56);
                } else {
                        /* a replay of what was sent before */
                        send_response(level, 1, 3, 3, stub, 20, -1);
                        run(dce);
                        CHECK(cb_done && cb_status == 0);
                        CHECK(start_call(dce, NULL) == 0);
                        server_recv(b);
                        server_seq--;
                        send_response(level, 1, 4, 3, stub, 20, -1);
                        server_seq++;
                }
                run(dce);
                CHECK(cb_done && cb_status < 0);
                CHECK(start_call(dce, NULL) == -EIO);
                dcerpc_destroy_context(dce);
        }
}

int
main(void)
{
        struct sockaddr_in sin;
        socklen_t len = sizeof(sin);

        alarm(60);
        listen_fd = socket(AF_INET, SOCK_STREAM, 0);
        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (bind(listen_fd, (struct sockaddr *)&sin, sizeof(sin)) ||
            listen(listen_fd, 5) ||
            getsockname(listen_fd, (struct sockaddr *)&sin, &len)) {
                perror("listen");
                return 1;
        }
        port = ntohs(sin.sin_port);

        test_bind();
        test_call(6, 1);
        test_call(5, 1);
        test_call(6, 0);
        test_call(5, 0);
        test_fragments();
        test_refused(5);
        test_refused(6);
        close(conn);
        if (failures) {
                printf("%d failures\n", failures);
                return 1;
        }
        return 0;
}
