/* -*-  mode:c; tab-width:8; c-basic-offset:8; indent-tabs-mode:nil;  -*- */
/*
   Copyright (C) 2026 by Ronnie Sahlberg <ronniesahlberg@gmail.com>

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/

/*
 * Several calls in flight on one connection, over a named pipe and over
 * TCP. The test is the server, and answers by script: over a pipe it
 * provides the smb2_cmd_*_async() calls libdcerpc makes (it is linked with
 * --allow-multiple-definition), over TCP it is at the other end of the
 * connection.
 *
 * Checked: all requests are sent before any reply, one WRITE at a time;
 * replies in another order, with their fragments mixed, reach their calls;
 * a FAULT ends only its own call; a server that does not offer to
 * multiplex gets one call at a time, over a pipe with PIPE_TRANSCEIVE; and
 * a reply cut in pieces at
 * any place.
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <smb2/smb2.h>
#include <smb2/libsmb2.h>
#include <smb2/libsmb2-raw.h>
#include <dcerpc/dcerpc.h>

static int failures;

#define CHECK(cond) do {                                                \
                if (!(cond)) {                                          \
                        printf("  FAIL %s:%d: %s\n", __FILE__,          \
                               __LINE__, #cond);                        \
                        failures++;                                     \
                }                                                       \
        } while (0)

#define CONC_MPX 0x10
#define NCALLS 4

/* All that the client has sent */
static uint8_t in[65536];
static size_t in_len;

/* ---------------------------------------------------- the pipe */

static int dummy_pdu;
static smb2_command_cb create_cb, write_cb, read_cb, ioctl_cb;
static void *create_priv, *write_priv, *read_priv, *ioctl_priv;
static uint8_t *read_buf;
static uint32_t write_len;
static int closed;

struct smb2_pdu *
smb2_cmd_create_async(struct smb2_context *smb2 _U_,
                      struct smb2_create_request *req _U_,
                      smb2_command_cb cb, void *cb_data)
{
        create_cb = cb;
        create_priv = cb_data;
        return (struct smb2_pdu *)&dummy_pdu;
}

struct smb2_pdu *
smb2_cmd_write_async(struct smb2_context *smb2 _U_,
                     struct smb2_write_request *req, int flags _U_,
                     smb2_command_cb cb, void *cb_data)
{
        CHECK(write_cb == NULL);
        write_cb = cb;
        write_priv = cb_data;
        write_len = req->length;
        CHECK(in_len + req->length <= sizeof(in));
        memcpy(in + in_len, req->buf, req->length);
        in_len += req->length;
        return (struct smb2_pdu *)&dummy_pdu;
}

struct smb2_pdu *
smb2_cmd_read_async(struct smb2_context *smb2 _U_,
                    struct smb2_read_request *req,
                    smb2_command_cb cb, void *cb_data)
{
        CHECK(read_cb == NULL);
        read_cb = cb;
        read_priv = cb_data;
        read_buf = req->buf;
        return (struct smb2_pdu *)&dummy_pdu;
}

struct smb2_pdu *
smb2_cmd_ioctl_async(struct smb2_context *smb2 _U_,
                     struct smb2_ioctl_request *req,
                     smb2_command_cb cb, void *cb_data)
{
        /* only when nothing else goes on */
        CHECK(ioctl_cb == NULL && read_cb == NULL && write_cb == NULL);
        ioctl_cb = cb;
        ioctl_priv = cb_data;
        CHECK(in_len + req->input_count <= sizeof(in));
        memcpy(in + in_len, req->input, req->input_count);
        in_len += req->input_count;
        return (struct smb2_pdu *)&dummy_pdu;
}

/* The replies to smb2_cmd_ioctl_async() are malloc()ed */
void
smb2_free_data(struct smb2_context *smb2 _U_, void *ptr)
{
        free(ptr);
}

struct smb2_pdu *
smb2_cmd_close_async(struct smb2_context *smb2 _U_,
                     struct smb2_close_request *req _U_,
                     smb2_command_cb cb _U_, void *cb_data _U_)
{
        closed++;
        return NULL;
}

void
smb2_queue_pdu(struct smb2_context *smb2 _U_, struct smb2_pdu *pdu _U_)
{
}

/* ---------------------------------------------------- one session */

struct session {
        struct smb2_context *smb2;      /* NULL over TCP */
        struct dcerpc_context *dce;
        int lfd;
        int fd;
};

/* Let the client do what it can without a reply */
static void
settle(struct session *s)
{
        int i;

        if (s->smb2) {
                while (write_cb) {
                        struct smb2_write_reply rep;
                        smb2_command_cb cb = write_cb;

                        memset(&rep, 0, sizeof(rep));
                        rep.count = write_len;
                        write_cb = NULL;
                        cb(s->smb2, 0, &rep, write_priv);
                }
                return;
        }
        for (i = 0; i < 20; i++) {
                struct pollfd pfd[2];

                pfd[0].fd = dcerpc_get_fd(s->dce);
                pfd[0].events = (short)dcerpc_which_events(s->dce);
                pfd[1].fd = s->fd == -1 ? s->lfd : s->fd;
                pfd[1].events = POLLIN;
                if (poll(pfd, 2, 5) == 0) {
                        continue;
                }
                if (pfd[1].revents && s->fd == -1) {
                        s->fd = accept(s->lfd, NULL, NULL);
                } else if (pfd[1].revents) {
                        ssize_t n = recv(s->fd, in + in_len,
                                         sizeof(in) - in_len, 0);

                        if (n <= 0) {
                                /* the client gave up on us */
                                return;
                        }
                        in_len += (size_t)n;
                }
                if (pfd[0].revents) {
                        dcerpc_service(s->dce, pfd[0].revents);
                }
        }
}

/* The server sends buf, piece bytes at a time */
static void
server_send(struct session *s, const uint8_t *buf, size_t len, size_t piece)
{
        size_t n;

        for (; len; buf += n, len -= n) {
                n = len < piece ? len : piece;
                if (s->smb2 && ioctl_cb) {
                        struct smb2_ioctl_reply rep;
                        smb2_command_cb cb = ioctl_cb;

                        memset(&rep, 0, sizeof(rep));
                        rep.output = malloc(n);
                        memcpy(rep.output, buf, n);
                        rep.output_count = (uint32_t)n;
                        ioctl_cb = NULL;
                        cb(s->smb2, n < len ? SMB2_STATUS_BUFFER_OVERFLOW :
                           0, &rep, ioctl_priv);
                } else if (s->smb2) {
                        struct smb2_read_reply rep;
                        smb2_command_cb cb = read_cb;

                        CHECK(cb != NULL);
                        if (cb == NULL) {
                                return;
                        }
                        memset(&rep, 0, sizeof(rep));
                        rep.data_length = (uint32_t)n;
                        memcpy(read_buf, buf, n);
                        read_cb = NULL;
                        cb(s->smb2, 0, &rep, read_priv);
                } else {
                        CHECK(send(s->fd, buf, n, 0) == (ssize_t)n);
                }
        }
        settle(s);
}

static void
put(uint8_t *b, uint32_t v, int bytes)
{
        while (bytes--) {
                *b++ = (uint8_t)v;
                v >>= 8;
        }
}

static size_t
put_header(uint8_t *b, int type, int flags, size_t len, uint32_t call_id)
{
        memset(b, 0, len);
        b[0] = 5;
        b[2] = (uint8_t)type;
        b[3] = (uint8_t)flags;
        b[4] = 0x10;
        put(b + 8, (uint32_t)len, 2);
        put(b + 12, call_id, 4);
        return len;
}

/* A fragment of a RESPONSE with stub bytes from..to of the reply to call */
static size_t
response(uint8_t *b, uint32_t call_id, int from, int to)
{
        int i;
        size_t len = put_header(b, 2, (from == 0 ? 1 : 0) |
                                (to == 16 ? 2 : 0), 24 + to - from, call_id);

        put(b + 16, 16 - from, 4);
        for (i = from; i < to; i++) {
                b[24 + i - from] = (uint8_t)(call_id * 16 + i);
        }
        return len;
}

static size_t
fault(uint8_t *b, uint32_t call_id)
{
        size_t len = put_header(b, 3, 3, 32, call_id);

        put(b + 24, 0x1c010003, 4);
        return len;
}

/* Take the requests sent so far; returns how many, and their call_id */
static int
requests(uint32_t *ids, int max)
{
        size_t o = 0;
        int n = 0;

        while (in_len - o >= 24) {
                size_t len = in[o + 8] | (in[o + 9] << 8);

                CHECK(in[o + 2] == 0 && len >= 24 && len <= in_len - o);
                if (len < 24 || len > in_len - o) {
                        break;
                }
                if (in[o + 3] & 0x02) {
                        if (n < max) {
                                ids[n] = in[o + 12];
                        }
                        n++;
                }
                o += len;
        }
        CHECK(o == in_len);
        in_len = 0;
        return n;
}

struct call {
        int done;       /* callbacks, and when the (last) one came */
        int order;
        int status;
        uint8_t data[16];
};

static int order;

static void
call_cb(struct dcerpc_context *dce, int status, void *data, void *cb_data)
{
        struct call *c = cb_data;

        c->done++;
        c->order = ++order;
        c->status = status;
        if (data) {
                memcpy(c->data, data, sizeof(c->data));
                dcerpc_free_data(dce, data);
        }
}

static int
rep_coder(char *name _U_, struct dcerpc_context *dce, struct dcerpc_pdu *pdu,
          struct dcerpc_iovec *iov, void *ptr)
{
        int i;

        for (i = 0; i < 16; i++) {
                if (dcerpc_uint8_coder("b", dce, pdu, iov,
                                       (uint8_t *)ptr + i)) {
                        return -1;
                }
        }
        return 0;
}

/* ptr is the number of bytes to send */
static int
req_coder(char *name _U_, struct dcerpc_context *dce, struct dcerpc_pdu *pdu,
          struct dcerpc_iovec *iov, void *ptr)
{
        int i;
        uint8_t v = 0;

        for (i = 0; i < *(int *)ptr; i++) {
                if (dcerpc_uint8_coder("b", dce, pdu, iov, &v)) {
                        return -1;
                }
        }
        return 0;
}

static int
good(const struct call *c, uint32_t call_id)
{
        int i;

        for (i = 0; i < 16; i++) {
                if (c->data[i] != (uint8_t)(call_id * 16 + i)) {
                        return 0;
                }
        }
        return c->done == 1 && c->status == 0;
}

static void
session_open(struct session *s, int tcp, int mpx)
{
        static p_syntax_id_t syntax = {
                { 0x12345678, 0x1234, 0xabcd,
                  { 0xef, 0x00, 0x01, 0x23, 0x45, 0x67, 0xcf, 0xfb } }, 1, 0
        };
        static const uint8_t ndr32[20] = {
                0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11,
                0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60,
                0x02, 0x00, 0x00, 0x00
        };
        struct call c;
        uint8_t b[56];

        memset(s, 0, sizeof(*s));
        memset(&c, 0, sizeof(c));
        s->lfd = s->fd = -1;
        in_len = 0;
        if (tcp) {
                struct sockaddr_in sin;
                socklen_t len = sizeof(sin);

                memset(&sin, 0, sizeof(sin));
                sin.sin_family = AF_INET;
                sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                s->lfd = socket(AF_INET, SOCK_STREAM, 0);
                CHECK(bind(s->lfd, (struct sockaddr *)&sin, len) == 0);
                CHECK(listen(s->lfd, 1) == 0);
                CHECK(getsockname(s->lfd, (struct sockaddr *)&sin,
                                  &len) == 0);
                s->dce = dcerpc_create_context(NULL);
                CHECK(dcerpc_set_ndr(s->dce, 1) == 0);
                CHECK(dcerpc_connect_tcp_async(s->dce, "127.0.0.1",
                                               ntohs(sin.sin_port), &syntax,
                                               call_cb, &c) == 0);
        } else {
                struct smb2_create_reply cr;

                s->smb2 = smb2_init_context();
                s->dce = dcerpc_create_context(s->smb2);
                CHECK(dcerpc_connect_context_async(s->dce, "pipe", &syntax,
                                                   call_cb, &c) == 0);
                memset(&cr, 0, sizeof(cr));
                create_cb(s->smb2, 0, &cr, create_priv);
        }
        settle(s);
        /* the BIND offers to multiplex */
        CHECK(in_len > 16 && in[2] == 11 && (in[3] & CONC_MPX));
        in_len = 0;

        put_header(b, 12, 3 | (mpx ? CONC_MPX : 0), sizeof(b), 2);
        put(b + 16, 4280, 2);
        put(b + 18, 4280, 2);
        b[28] = 1;
        memcpy(b + 36, ndr32, 20);
        server_send(s, b, sizeof(b), sizeof(b));
        CHECK(c.done == 1 && c.status == 0);
}

static void
session_close(struct session *s)
{
        closed = 0;
        dcerpc_destroy_context(s->dce);
        if (s->smb2) {
                CHECK(closed == 1);
                /* the READ it left behind is still answered */
                if (read_cb) {
                        smb2_command_cb cb = read_cb;

                        read_cb = NULL;
                        cb(s->smb2, SMB2_STATUS_CANCELLED, NULL, read_priv);
                }
                smb2_destroy_context(s->smb2);
        } else {
                close(s->fd);
                close(s->lfd);
        }
}

static void
start_calls(struct session *s, struct call *c)
{
        /* one byte, some, and enough for three fragments */
        static int lens[NCALLS] = { 1, 40, 10000, 7 };
        int i;

        memset(c, 0, NCALLS * sizeof(*c));
        order = 0;
        for (i = 0; i < NCALLS; i++) {
                CHECK(dcerpc_call_async(s->dce, 1, req_coder, &lens[i],
                                        rep_coder, 16, call_cb,
                                        &c[i]) == 0);
        }
        settle(s);
}

/* ---------------------------------------------------- the tests */

static void
test_mixed(int tcp, size_t piece)
{
        struct session s;
        struct call c[NCALLS];
        uint32_t id[NCALLS];
        uint8_t b[512];
        size_t o = 0;

        printf("%s: mixed replies, %zu bytes at a time\n",
               tcp ? "tcp" : "pipe", piece);
        session_open(&s, tcp, 1);
        start_calls(&s, c);
        CHECK(requests(id, NCALLS) == NCALLS);
        CHECK(id[0] == 3 && id[1] == 4 && id[2] == 5 && id[3] == 6);

        o += response(b + o, id[3], 0, 8);
        o += response(b + o, id[1], 0, 3);
        o += fault(b + o, id[2]);
        o += response(b + o, id[3], 8, 12);
        o += response(b + o, id[1], 3, 16);
        o += response(b + o, id[0], 0, 16);
        o += response(b + o, id[3], 12, 16);
        server_send(&s, b, o, piece);
        CHECK(c[2].order == 1 && c[1].order == 2 && c[0].order == 3 &&
              c[3].order == 4);
        CHECK(good(&c[0], id[0]) && good(&c[1], id[1]) &&
              good(&c[3], id[3]));
        CHECK(c[2].done == 1 && c[2].status == -EACCES);
        /* nothing is read while nothing is expected */
        CHECK(tcp || read_cb == NULL);

        /* and it goes on */
        start_calls(&s, c);
        CHECK(requests(id, NCALLS) == NCALLS && id[0] == 7);
        server_send(&s, b, response(b, id[1], 0, 16), piece);
        CHECK(good(&c[1], id[1]) && c[0].done == 0);
        session_close(&s);
        CHECK(c[0].status == -ECANCELED && c[3].status == -ECANCELED);
        CHECK(c[0].done == 1 && c[1].done == 1 && c[3].done == 1);
}

static void
test_no_multiplex(int tcp, size_t piece)
{
        struct session s;
        struct call c[NCALLS];
        uint32_t id = 0;
        uint8_t b[64];
        int i;

        printf("%s: a server that takes one call at a time\n",
               tcp ? "tcp" : "pipe");
        session_open(&s, tcp, 0);
        start_calls(&s, c);
        for (i = 0; i < NCALLS; i++) {
                CHECK(requests(&id, 1) == 1 && id == (uint32_t)i + 3);
                CHECK(c[i].done == 0);
                server_send(&s, b, response(b, id, 0, 16), piece);
                CHECK(good(&c[i], id));
        }
        CHECK(requests(&id, 1) == 0);
        session_close(&s);
}

/* What can not be for any call ends them all */
static void
test_bad_reply(int tcp, int which)
{
        struct session s;
        struct call c[NCALLS];
        uint8_t b[128];
        size_t len;
        int i;

        printf("%s: bad reply %d\n", tcp ? "tcp" : "pipe", which);
        session_open(&s, tcp, 1);
        start_calls(&s, c);
        switch (which) {
        case 0:         /* a call that is not there */
                len = response(b, 99, 0, 16);
                break;
        case 1:         /* a FAULT within a reply */
                len = response(b, 3, 0, 8);
                len += fault(b + len, 3);
                break;
        case 2:         /* no RESPONSE at all */
                len = put_header(b, 12, 3, 32, 4);
                break;
        default:        /* too short */
                len = put_header(b, 2, 3, 20, 4);
                break;
        }
        server_send(&s, b, len, sizeof(b));
        for (i = 0; i < NCALLS; i++) {
                CHECK(c[i].done == 1 && c[i].status == -EPROTO);
        }
        CHECK(dcerpc_call_async(s.dce, 1, req_coder, &i, rep_coder, 16,
                                call_cb, &c[0]) == -EIO);
        closed = 1;
        dcerpc_destroy_context(s.dce);
        if (tcp) {
                close(s.fd);
                close(s.lfd);
        } else {
                CHECK(read_cb == NULL);
                smb2_destroy_context(s.smb2);
        }
}

int
main(void)
{
        int tcp, i;

        for (tcp = 0; tcp < 2; tcp++) {
                test_mixed(tcp, 512);
                test_mixed(tcp, 7);
                test_mixed(tcp, 1);
                test_no_multiplex(tcp, 512);
                test_no_multiplex(tcp, 9);
                for (i = 0; i < 4; i++) {
                        test_bad_reply(tcp, i);
                }
        }
        if (failures) {
                printf("%d failures\n", failures);
                return 1;
        }
        return 0;
}
