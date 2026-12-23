/* -*-  mode:c; tab-width:8; c-basic-offset:8; indent-tabs-mode:nil;  -*- */
/*
   Copyright (C) 2026 by Ronnie Sahlberg <ronniesahlberg@gmail.com>

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/

/*
 * Connection-oriented DCE/RPC server runtime ([C706] 12, [MS-RPCE] 2.2.2)
 * for named pipes, without the transport. See <dcerpc/server.h>.
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#ifndef _GNU_SOURCE
#define _GNU_SOURCE     /* strdup() under strict -std= modes */
#endif

#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <dcerpc/dcerpc.h>
#include <dcerpc/server.h>

#include "dcerpc-private.h"

/* PDU types and flags ([C706] 12.6.3.1, 12.6.3.3) */
#define PTYPE_REQUEST            0
#define PTYPE_RESPONSE           2
#define PTYPE_FAULT              3
#define PTYPE_BIND              11
#define PTYPE_BIND_ACK          12
#define PTYPE_BIND_NAK          13
#define PTYPE_ALTER_CONTEXT     14
#define PTYPE_ALTER_CONTEXT_RESP 15
#define PTYPE_AUTH3             16
#define PTYPE_SHUTDOWN          17
#define PTYPE_CO_CANCEL         18
#define PTYPE_ORPHANED          19

#define PFC_FIRST_FRAG          0x01
#define PFC_LAST_FRAG           0x02
/* in BIND and BIND_ACK ([MS-RPCE] 2.2.2.3) */
#define PFC_SUPPORT_HEADER_SIGN 0x04
#define PFC_OBJECT_UUID         0x80

#define DREP_LITTLE_ENDIAN      0x10

/* p_cont_def_result_t and p_provider_reason_t ([C706] 12.6.3.1) */
#define RESULT_ACCEPTANCE       0
#define RESULT_PROVIDER_REJECTION 2
#define RESULT_NEGOTIATE_ACK    3
#define REASON_NOT_SPECIFIED    0
#define REASON_ABSTRACT_SYNTAX_NOT_SUPPORTED 1
#define REASON_TRANSFER_SYNTAXES_NOT_SUPPORTED 2

/* Reasons of a BIND_NAK ([C706] 12.6.3.1, [MS-RPCE] 2.2.2.5) */
#define NAK_AUTH_TYPE_NOT_RECOGNIZED 8
#define NAK_INVALID_CHECKSUM    9

#define COMMON_HDR              16
/* auth_type, auth_level, auth_pad_length, reserved, auth_context_id */
#define SEC_TRAILER             8
/* The stub before a sec_trailer is padded to this ([MS-RPCE] 2.2.2.11) */
#define AUTH_PAD_ALIGN          16
#define REQUEST_HDR             8   /* alloc_hint, p_cont_id, opnum */
#define RESPONSE_HDR            8   /* alloc_hint, p_cont_id, cancel, pad */

/*
 * Largest fragment: frag_length is 16 bits; a multiple of 8 so stub data
 * in a non-final fragment stays 8-aligned.
 */
#define MAX_FRAG                0xfff8
/* Fragment size before a BIND has negotiated one */
#define DEFAULT_FRAG            4280
/* Largest reassembled REQUEST stub */
#define MAX_REQUEST_STUB        (4 * 1024 * 1024)
/*
 * Output not yet read by the client. A client that only writes PDUs and
 * never reads the replies would otherwise grow it without bound.
 */
#define MAX_OUTPUT              (32 * 1024 * 1024)
#define ASSOC_GROUP             0x12345

/* Bind time feature negotiation: 6cb71c2c-9812-4540-<bitmask> v1 */
#define BTFN_V1                 0x6cb71c2c
#define BTFN_V2                 0x9812
#define BTFN_V3                 0x4540

struct server_iface {
        struct server_iface *next;
        p_syntax_id_t syntax;
        const struct dcerpc_procedure *procs;
        const struct dcerpc_stub *stubs;
        dcerpc_server_dispatch_fn fn;
        void *private_data;
        uint32_t flavors;
};

struct dcerpc_server {
        char *pipe_name;
        struct server_iface *ifaces;
        struct dcerpc_context *dce;     /* for the coders */
        int npipes;
        uint16_t max_xmit;              /* 0, or the largest we send */
        uint16_t tcp_port;              /* 0 for a named pipe */
        int kerberos;
        dcerpc_server_authorize_fn authorize_fn;
        void *authorize_private;
        dcerpc_server_log_fn log_fn;
        void *log_private;
        int log_level;
};

struct pres_context {
        uint16_t id;
        struct server_iface *iface;
        int ndr64;
};

struct dcerpc_server_call {
        struct dcerpc_server_call *next;
        struct dcerpc_server_pipe *pipe;   /* NULL when detached */
        struct server_iface *iface;
        uint32_t call_id;
        uint16_t context_id;
        uint16_t opnum;
        uint32_t flags;                    /* request NDR flavor */
        uint32_t reply_flags;
        uint8_t *stub;
        size_t stub_len;
};

struct dcerpc_server_pipe {
        struct dcerpc_server *srv;
        void *private_data;

        struct pres_context *contexts;
        int ncontexts;
        uint16_t max_xmit;

        enum {
                AUTH_NONE,              /* the client did not ask for it */
                AUTH_STARTED,           /* waiting for its AUTH3 */
                AUTH_DONE,
                AUTH_FAILED
        } auth;
        struct dcerpc_gss *gss;
        uint8_t auth_level;
        uint32_t auth_context_id;
        int header_sign;

        /* bytes written that do not yet form a complete PDU */
        uint8_t *in_buf;
        size_t in_len;

        /* a fragmented REQUEST being reassembled */
        int req_active;
        uint32_t req_call_id;
        uint16_t req_context_id;
        uint16_t req_opnum;
        int req_little_endian;
        uint8_t *req_stub;
        size_t req_stub_len;

        /* output PDUs back to back; reads return one fragment at a time */
        uint8_t *out_buf;
        size_t out_len;
        size_t out_pos;
        size_t out_frag_left;

        struct dcerpc_server_call *calls;  /* dispatched, not finished */
};

static uint16_t
get16(const uint8_t *p, int le)
{
        return le ? (uint16_t)(p[0] | (p[1] << 8)) :
                    (uint16_t)((p[0] << 8) | p[1]);
}

static uint32_t
get32(const uint8_t *p, int le)
{
        return le ? (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
                    ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24) :
                    ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
                    ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void
put16(uint8_t *p, uint16_t v)
{
        p[0] = (uint8_t)v;
        p[1] = (uint8_t)(v >> 8);
}

static void
put32(uint8_t *p, uint32_t v)
{
        p[0] = (uint8_t)v;
        p[1] = (uint8_t)(v >> 8);
        p[2] = (uint8_t)(v >> 16);
        p[3] = (uint8_t)(v >> 24);
}

/*
 * A p_syntax_id_t on the wire, in the PDU's byte order: the UUID and a
 * 32-bit if_version, the major version in the low 16 bits and the minor
 * in the high 16 ([C706] 12.6.3.1).
 */
static void
get_syntax(const uint8_t *p, int le, p_syntax_id_t *s)
{
        uint32_t version;

        s->uuid.v1 = get32(p, le);
        s->uuid.v2 = get16(p + 4, le);
        s->uuid.v3 = get16(p + 6, le);
        memcpy(s->uuid.v4, p + 8, 8);
        version = get32(p + 16, le);
        s->vers = (uint16_t)version;
        s->vers_minor = (uint16_t)(version >> 16);
}

/* A p_syntax_id_t in a little-endian reply */
static void
put_syntax(uint8_t *p, const p_syntax_id_t *s)
{
        put32(p, s->uuid.v1);
        put16(p + 4, s->uuid.v2);
        put16(p + 6, s->uuid.v3);
        memcpy(p + 8, s->uuid.v4, 8);
        put32(p + 16, (uint32_t)s->vers | ((uint32_t)s->vers_minor << 16));
}

static int
uuid_equal(const dcerpc_uuid_t *a, const dcerpc_uuid_t *b)
{
        return a->v1 == b->v1 && a->v2 == b->v2 && a->v3 == b->v3 &&
               !memcmp(a->v4, b->v4, 8);
}

static int
syntax_equal(const p_syntax_id_t *a, const p_syntax_id_t *b)
{
        return uuid_equal(&a->uuid, &b->uuid) && a->vers == b->vers &&
               a->vers_minor == b->vers_minor;
}

/* ------------------------------------------------------------------ */
/* Server and interfaces                                               */
/* ------------------------------------------------------------------ */

struct dcerpc_server *
dcerpc_server_create(const char *pipe_name)
{
        struct dcerpc_server *srv;

        if (pipe_name == NULL) {
                return NULL;
        }
        srv = calloc(1, sizeof(*srv));
        if (srv == NULL) {
                return NULL;
        }
        srv->pipe_name = strdup(pipe_name);
        srv->dce = dcerpc_create_context(NULL);
        if (srv->pipe_name == NULL || srv->dce == NULL) {
                dcerpc_server_destroy(srv);
                return NULL;
        }
        return srv;
}

void
dcerpc_server_destroy(struct dcerpc_server *srv)
{
        struct server_iface *i;

        if (srv == NULL) {
                return;
        }
        while ((i = srv->ifaces) != NULL) {
                srv->ifaces = i->next;
                free(i);
        }
        if (srv->dce) {
                dcerpc_destroy_context(srv->dce);
        }
        free(srv->pipe_name);
        free(srv);
}

void
dcerpc_server_set_log(struct dcerpc_server *srv, int level,
                      dcerpc_server_log_fn fn, void *private_data)
{
        srv->log_fn = fn;
        srv->log_private = private_data;
        srv->log_level = level;
}

/* Whether a message at level would be logged */
static int
log_on(struct dcerpc_server *srv, int level)
{
        return srv->log_fn != NULL && level <= srv->log_level;
}

static void
srv_log(struct dcerpc_server *srv, int level, const char *fmt, ...)
        DCERPC_PRINTF(3, 4);

static void
srv_log(struct dcerpc_server *srv, int level, const char *fmt, ...)
{
        char msg[512];
        va_list ap;
        int n;

        if (!log_on(srv, level)) {
                return;
        }
        n = snprintf(msg, sizeof(msg), "%s: ", srv->pipe_name);
        if (n < 0 || (size_t)n >= sizeof(msg)) {
                n = 0;
        }
        va_start(ap, fmt);
        vsnprintf(msg + n, sizeof(msg) - n, fmt, ap);
        va_end(ap);
        srv->log_fn(srv->log_private, level, msg);
}

/* "uuid vM.m" of an interface, for log messages */
static const char *
syntax_str(const p_syntax_id_t *s, char *buf, size_t len)
{
        const dcerpc_uuid_t *u = &s->uuid;

        snprintf(buf, len, "%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x"
                 " v%u.%u", u->v1, u->v2, u->v3, u->v4[0], u->v4[1],
                 u->v4[2], u->v4[3], u->v4[4], u->v4[5], u->v4[6], u->v4[7],
                 s->vers, s->vers_minor);
        return buf;
}

static const char *
flavor_str(int ndr64, int le)
{
        return ndr64 ? (le ? "NDR64" : "NDR64 big-endian") :
                       (le ? "NDR32" : "NDR32 big-endian");
}

/* A debug hex dump of buf, 16 bytes a line with their ASCII */
static void
log_hex(struct dcerpc_server *srv, const uint8_t *buf, size_t len)
{
        char line[80];
        size_t off, i;
        int n;

        for (off = 0; off < len; off += 16) {
                n = snprintf(line, sizeof(line), "  %04zx ", off);
                for (i = 0; i < 16; i++) {
                        if (i == 8) {
                                line[n++] = ' ';
                        }
                        if (off + i < len) {
                                n += snprintf(line + n, sizeof(line) - n,
                                              " %02x", buf[off + i]);
                        } else {
                                n += snprintf(line + n, sizeof(line) - n,
                                              "   ");
                        }
                }
                line[n++] = ' ';
                line[n++] = ' ';
                for (i = 0; i < 16 && off + i < len; i++) {
                        uint8_t c = buf[off + i];

                        line[n++] = c >= 0x20 && c < 0x7f ? (char)c : '.';
                }
                line[n] = '\0';
                srv_log(srv, DCERPC_SERVER_LOG_DEBUG, "%s", line);
        }
}

/*
 * A debug transcoding of a decoded request (req NULL) or reply to YAML,
 * as utils/dcerpc prints them: one message per line.
 */
static void
log_yaml(struct dcerpc_server *srv, const char *name, dcerpc_coder coder,
         void *data, void *req)
{
        struct dcerpc_context *dce = srv->dce;
        struct dcerpc_iovec iov = {0};
        struct dcerpc_pdu *pdu;
        char *line, *next;

        pdu = dcerpc_allocate_pdu(dce, DCERPC_ENCODE | ENCODING_YAML, 16);
        if (pdu == NULL) {
                return;
        }
        if (req) {
                dcerpc_set_request(pdu, req);
        }
        if (dcerpc_do_coder((char *)name, dce, pdu, &iov, data, coder) ||
            iov.buf == NULL) {
                srv_log(srv, DCERPC_SERVER_LOG_DEBUG,
                        "%s: no YAML: %s", name, dcerpc_get_error(dce));
        } else {
                for (line = (char *)iov.buf; line && *line; line = next) {
                        next = strchr(line, '\n');
                        if (next) {
                                *next++ = '\0';
                        }
                        srv_log(srv, DCERPC_SERVER_LOG_DEBUG, "  %s", line);
                }
        }
        dcerpc_free_iovec(&iov);
        dcerpc_free_pdu(dce, pdu);
}

int
dcerpc_server_set_max_xmit_frag(struct dcerpc_server *srv, uint16_t max)
{
        max &= ~(uint16_t)7;
        if (max < COMMON_HDR + RESPONSE_HDR + 8) {
                return -1;
        }
        srv->max_xmit = max;
        return 0;
}

void
dcerpc_server_set_tcp_port(struct dcerpc_server *srv, uint16_t port)
{
        srv->tcp_port = port;
}

int
dcerpc_server_set_kerberos(struct dcerpc_server *srv _U_)
{
#ifdef HAVE_GSSAPI
        srv->kerberos = 1;
        return 0;
#else
        return -1;
#endif
}

void
dcerpc_server_set_authorize(struct dcerpc_server *srv,
                            dcerpc_server_authorize_fn fn,
                            void *private_data)
{
        srv->authorize_fn = fn;
        srv->authorize_private = private_data;
}

const char *
dcerpc_server_get_pipe_name(struct dcerpc_server *srv)
{
        return srv->pipe_name;
}

static struct server_iface *
find_iface(struct dcerpc_server *srv, const p_syntax_id_t *syntax)
{
        struct server_iface *i;

        for (i = srv->ifaces; i; i = i->next) {
                if (syntax_equal(&i->syntax, syntax)) {
                        return i;
                }
        }
        return NULL;
}

static int
add_iface(struct dcerpc_server *srv, const p_syntax_id_t *interface,
          const struct dcerpc_procedure *procs,
          const struct dcerpc_stub *stubs,
          dcerpc_server_dispatch_fn fn, void *private_data,
          uint32_t flavors)
{
        struct server_iface *i;

        if (interface == NULL || find_iface(srv, interface)) {
                return -1;
        }
        i = calloc(1, sizeof(*i));
        if (i == NULL) {
                return -1;
        }
        i->syntax = *interface;
        i->procs = procs;
        i->stubs = stubs;
        i->fn = fn;
        i->private_data = private_data;
        i->flavors = flavors & DCERPC_SERVER_ALL_NDR;
        i->next = srv->ifaces;
        srv->ifaces = i;
        return 0;
}

int
dcerpc_server_add_interface(struct dcerpc_server *srv,
                            const p_syntax_id_t *interface,
                            const struct dcerpc_procedure *procs,
                            const struct dcerpc_stub *stubs,
                            uint32_t flavors)
{
        if (procs == NULL || stubs == NULL) {
                return -1;
        }
        return add_iface(srv, interface, procs, stubs, NULL, NULL, flavors);
}

int
dcerpc_server_add_raw_interface(struct dcerpc_server *srv,
                                const p_syntax_id_t *interface,
                                dcerpc_server_dispatch_fn fn,
                                void *private_data,
                                uint32_t flavors)
{
        if (fn == NULL) {
                return -1;
        }
        return add_iface(srv, interface, NULL, NULL, fn, private_data,
                         flavors);
}

/* ------------------------------------------------------------------ */
/* Pipes and output                                                    */
/* ------------------------------------------------------------------ */

struct dcerpc_server_pipe *
dcerpc_server_pipe_create(struct dcerpc_server *srv, void *private_data)
{
        struct dcerpc_server_pipe *pipe;

        pipe = calloc(1, sizeof(*pipe));
        if (pipe == NULL) {
                return NULL;
        }
        pipe->srv = srv;
        pipe->private_data = private_data;
        srv->npipes++;
        return pipe;
}

void
dcerpc_server_pipe_destroy(struct dcerpc_server_pipe *pipe)
{
        struct dcerpc_server_call *c;

        if (pipe == NULL) {
                return;
        }
        for (c = pipe->calls; c; c = c->next) {
                c->pipe = NULL;
        }
        pipe->srv->npipes--;
#ifdef HAVE_GSSAPI
        dcerpc_gss_destroy(pipe->gss);
#endif
        free(pipe->contexts);
        free(pipe->in_buf);
        free(pipe->req_stub);
        free(pipe->out_buf);
        free(pipe);
}

void *
dcerpc_server_pipe_get_private(struct dcerpc_server_pipe *pipe)
{
        return pipe->private_data;
}

struct dcerpc_server *
dcerpc_server_pipe_get_server(struct dcerpc_server_pipe *pipe)
{
        return pipe->srv;
}

int
dcerpc_server_pipe_has_output(struct dcerpc_server_pipe *pipe)
{
        return pipe->out_pos < pipe->out_len;
}

int
dcerpc_server_pipe_calls_pending(struct dcerpc_server_pipe *pipe)
{
        struct dcerpc_server_call *c;
        int n = 0;

        for (c = pipe->calls; c; c = c->next) {
                n++;
        }
        return n;
}

size_t
dcerpc_server_pipe_read(struct dcerpc_server_pipe *pipe, uint8_t *buf,
                        size_t max, int *more)
{
        size_t len;

        *more = 0;
        if (pipe->out_pos >= pipe->out_len) {
                return 0;
        }
        if (pipe->out_frag_left == 0) {
                pipe->out_frag_left = get16(pipe->out_buf + pipe->out_pos + 8,
                                            1);
        }
        len = pipe->out_frag_left;
        if (len > max) {
                len = max;
                *more = 1;
        }
        memcpy(buf, pipe->out_buf + pipe->out_pos, len);
        pipe->out_pos += len;
        pipe->out_frag_left -= len;
        if (pipe->out_pos == pipe->out_len) {
                pipe->out_pos = 0;
                pipe->out_len = 0;
        }
        return len;
}

/* Room for len more output bytes; returns where they go */
static uint8_t *
out_reserve(struct dcerpc_server_pipe *pipe, size_t len)
{
        uint8_t *nb;

        if (pipe->out_pos > 0) {
                memmove(pipe->out_buf, pipe->out_buf + pipe->out_pos,
                        pipe->out_len - pipe->out_pos);
                pipe->out_len -= pipe->out_pos;
                pipe->out_pos = 0;
        }
        if (len > MAX_OUTPUT - pipe->out_len) {
                srv_log(pipe->srv, DCERPC_SERVER_LOG_ERROR,
                        "%zu bytes of output not read by the client",
                        pipe->out_len);
                return NULL;
        }
        nb = realloc(pipe->out_buf, pipe->out_len + len);
        if (nb == NULL) {
                return NULL;
        }
        pipe->out_buf = nb;
        memset(nb + pipe->out_len, 0, len);
        pipe->out_len += len;
        return nb + pipe->out_len - len;
}

/* The common header of a little-endian output PDU */
static void
put_common(uint8_t *p, uint8_t ptype, uint8_t pfc, uint16_t frag_len,
           uint32_t call_id)
{
        p[0] = 5;
        p[1] = 0;
        p[2] = ptype;
        p[3] = pfc;
        p[4] = DREP_LITTLE_ENDIAN;
        put16(p + 8, frag_len);
        put16(p + 10, 0);
        put32(p + 12, call_id);
}

/* The sec_trailer of an output PDU, and room for its token */
static uint8_t *
put_sec_trailer(struct dcerpc_server_pipe *pipe, uint8_t *p, uint8_t pad)
{
        p[0] = DCERPC_AUTH_TYPE_KERBEROS;
        p[1] = pipe->auth_level;
        p[2] = pad;
        p[3] = 0;
        put32(p + 4, pipe->auth_context_id);
        return p + SEC_TRAILER;
}

/* The length of the token that protects a PDU, 0 if none does */
static size_t
auth_token_len(struct dcerpc_server_pipe *pipe _U_)
{
#ifdef HAVE_GSSAPI
        if (pipe->auth == AUTH_DONE) {
                return dcerpc_gss_token_len(pipe->gss, pipe->auth_level ==
                                            DCERPC_AUTH_LEVEL_PRIVACY,
                                            AUTH_PAD_ALIGN);
        }
#endif
        return 0;
}

/*
 * A RESPONSE fragment or a FAULT with this data after the 24 byte header.
 * Once the client has authenticated it is signed or sealed, as part of a
 * sequence: so in the order it is sent.
 */
static int
queue_pdu(struct dcerpc_server_pipe *pipe, uint8_t ptype, uint8_t pfc,
          uint32_t call_id, uint16_t context_id, uint32_t alloc_hint,
          const uint8_t *data, size_t len)
{
        size_t hdr = COMMON_HDR + RESPONSE_HDR;
        size_t token_len = auth_token_len(pipe);
        size_t pad = 0, total = hdr + len;
        uint8_t *p;

        if (pipe->auth == AUTH_DONE) {
                if (token_len == 0) {
                        return -1;
                }
                pad = (AUTH_PAD_ALIGN - len % AUTH_PAD_ALIGN) %
                        AUTH_PAD_ALIGN;
                total += pad + SEC_TRAILER + token_len;
        }
        p = out_reserve(pipe, total);
        if (p == NULL) {
                return -1;
        }
        put_common(p, ptype, pfc, (uint16_t)total, call_id);
        put32(p + 16, alloc_hint);
        put16(p + 20, context_id);
        if (len) {
                memcpy(p + hdr, data, len);
        }
#ifdef HAVE_GSSAPI
        if (pipe->auth == AUTH_DONE) {
                size_t pre = pipe->header_sign ? hdr : 0;
                size_t post = pipe->header_sign ? SEC_TRAILER : 0;
                uint8_t *token;

                put16(p + 10, (uint16_t)token_len);
                token = put_sec_trailer(pipe, p + hdr + len + pad,
                                        (uint8_t)pad);
                if (dcerpc_gss_protect(pipe->gss, pipe->auth_level ==
                                       DCERPC_AUTH_LEVEL_PRIVACY,
                                       p + hdr - pre, pre, len + pad, post,
                                       token, token_len)) {
                        srv_log(pipe->srv, DCERPC_SERVER_LOG_ERROR,
                                "could not protect the reply: %s",
                                dcerpc_gss_error(pipe->gss));
                        /* it is not to be sent like this */
                        pipe->out_len -= total;
                        return -1;
                }
        }
#endif
        return 0;
}

static int
queue_fault(struct dcerpc_server_pipe *pipe, uint32_t call_id,
            uint16_t context_id, uint32_t status)
{
        uint8_t data[8] = { 0 };        /* status, reserved */

        put32(data, status);
        return queue_pdu(pipe, PTYPE_FAULT, PFC_FIRST_FRAG | PFC_LAST_FRAG,
                         call_id, context_id, 0, data, sizeof(data));
}

/*
 * A RESPONSE in fragments of at most the negotiated size; the stub data
 * of all but the last is a multiple of 8, or AUTH_PAD_ALIGN if it is
 * protected.
 */
static int
queue_response(struct dcerpc_server_pipe *pipe, uint32_t call_id,
               uint16_t context_id, const uint8_t *stub, size_t stub_len)
{
        size_t max_xmit = pipe->max_xmit ? pipe->max_xmit : DEFAULT_FRAG;
        size_t max_stub = (max_xmit - COMMON_HDR - RESPONSE_HDR) & ~(size_t)7;
        size_t off = 0;

        if (pipe->auth == AUTH_DONE) {
                size_t overhead = COMMON_HDR + RESPONSE_HDR + SEC_TRAILER +
                        auth_token_len(pipe);

                if (max_xmit < overhead + AUTH_PAD_ALIGN) {
                        srv_log(pipe->srv, DCERPC_SERVER_LOG_ERROR,
                                "fragments of %zu bytes have no room for "
                                "an auth trailer", max_xmit);
                        return -1;
                }
                max_stub = (max_xmit - overhead) &
                        ~(size_t)(AUTH_PAD_ALIGN - 1);
        }
        do {
                size_t chunk = stub_len - off;
                uint8_t pfc = 0;

                if (chunk > max_stub) {
                        chunk = max_stub;
                }
                if (off == 0) {
                        pfc |= PFC_FIRST_FRAG;
                }
                if (off + chunk == stub_len) {
                        pfc |= PFC_LAST_FRAG;
                }
                if (queue_pdu(pipe, PTYPE_RESPONSE, pfc, call_id, context_id,
                              (uint32_t)(stub_len - off), stub + off,
                              chunk)) {
                        return -1;
                }
                off += chunk;
        } while (off < stub_len);
        return 0;
}

/* ------------------------------------------------------------------ */
/* BIND and ALTER_CONTEXT                                              */
/* ------------------------------------------------------------------ */

static struct pres_context *
find_context(struct dcerpc_server_pipe *pipe, uint16_t id)
{
        int i;

        for (i = 0; i < pipe->ncontexts; i++) {
                if (pipe->contexts[i].id == id) {
                        return &pipe->contexts[i];
                }
        }
        return NULL;
}

static int
add_context(struct dcerpc_server_pipe *pipe, uint16_t id,
            struct server_iface *iface, int ndr64)
{
        struct pres_context *c = find_context(pipe, id);

        if (c == NULL) {
                c = realloc(pipe->contexts,
                            (pipe->ncontexts + 1) * sizeof(*c));
                if (c == NULL) {
                        return -1;
                }
                pipe->contexts = c;
                c = &pipe->contexts[pipe->ncontexts++];
        }
        c->id = id;
        c->iface = iface;
        c->ndr64 = ndr64;
        return 0;
}

#ifdef HAVE_GSSAPI
static int
queue_bind_nak(struct dcerpc_server_pipe *pipe, uint32_t call_id,
               uint16_t reason)
{
        uint8_t *p = out_reserve(pipe, 24);

        if (p == NULL) {
                return -1;
        }
        put_common(p, PTYPE_BIND_NAK, PFC_FIRST_FRAG | PFC_LAST_FRAG, 24,
                   call_id);
        put16(p + 16, reason);
        p[18] = 1;                      /* one version supported: 5.0 */
        p[19] = 5;
        return 0;
}

/* A token from the client. *out, if not NULL, is the answer. */
static int
auth_step(struct dcerpc_server_pipe *pipe, const uint8_t *token, size_t len,
          uint8_t **out, size_t *out_len)
{
        int rc = dcerpc_gss_accept(pipe->gss, pipe->auth_level ==
                                   DCERPC_AUTH_LEVEL_PRIVACY, token, len,
                                   out, out_len);

        if (rc < 0) {
                pipe->auth = AUTH_FAILED;
                srv_log(pipe->srv, DCERPC_SERVER_LOG_ERROR, "%s",
                        dcerpc_gss_error(pipe->gss));
        } else {
                pipe->auth = rc ? AUTH_STARTED : AUTH_DONE;
        }
        return rc;
}

/*
 * The authentication a BIND asks for. *len is set to where its body ends.
 * *token is the answer to send, if any. If the BIND is to be rejected *nak
 * is set to the reason. Returns -1 if the client can not go on.
 */
static int
bind_auth(struct dcerpc_server_pipe *pipe, const uint8_t *pdu, size_t *len,
          int le, int alter, int *nak, uint8_t **token, size_t *token_len)
{
        uint16_t auth_len = get16(pdu + 10, le);
        size_t t;

        /* Who the client is does not change during a connection */
        if ((!alter && (pipe->ncontexts || pipe->auth != AUTH_NONE)) ||
            (alter && auth_len)) {
                srv_log(pipe->srv, DCERPC_SERVER_LOG_ERROR,
                        "BIND: already bound");
                return -1;
        }
        if (auth_len == 0) {
                return 0;
        }
        if (COMMON_HDR + 12 + SEC_TRAILER + (size_t)auth_len > *len) {
                srv_log(pipe->srv, DCERPC_SERVER_LOG_ERROR,
                        "BIND: bad auth trailer");
                return -1;
        }
        t = *len - auth_len - SEC_TRAILER;
        *len = t;
        if (pdu[t] != DCERPC_AUTH_TYPE_KERBEROS ||
            (pdu[t + 1] != DCERPC_AUTH_LEVEL_INTEGRITY &&
             pdu[t + 1] != DCERPC_AUTH_LEVEL_PRIVACY)) {
                srv_log(pipe->srv, DCERPC_SERVER_LOG_INFO,
                        "BIND: auth type %u level %u is not supported",
                        pdu[t], pdu[t + 1]);
                *nak = NAK_AUTH_TYPE_NOT_RECOGNIZED;
                return 0;
        }
        pipe->gss = dcerpc_gss_create();
        if (pipe->gss == NULL) {
                return -1;
        }
        pipe->auth_level = pdu[t + 1];
        pipe->auth_context_id = get32(pdu + t + 4, le);
        pipe->header_sign = (pdu[3] & PFC_SUPPORT_HEADER_SIGN) != 0;
        if (auth_step(pipe, pdu + t + SEC_TRAILER, auth_len, token,
                      token_len) < 0) {
                *nak = NAK_INVALID_CHECKSUM;
        }
        return 0;
}

/*
 * The client's last token. There is no answer to an AUTH3: if it is bad
 * the requests that follow are faulted.
 */
static void
process_auth3(struct dcerpc_server_pipe *pipe, const uint8_t *pdu, size_t len,
              int le)
{
        uint16_t auth_len = get16(pdu + 10, le);
        uint8_t *out = NULL;
        size_t out_len = 0;
        size_t t;

        if (pipe->auth != AUTH_STARTED) {
                return;
        }
        t = len - auth_len - SEC_TRAILER;
        if (auth_len == 0 ||
            COMMON_HDR + SEC_TRAILER + (size_t)auth_len > len ||
            pdu[t] != DCERPC_AUTH_TYPE_KERBEROS ||
            pdu[t + 1] != pipe->auth_level ||
            get32(pdu + t + 4, le) != pipe->auth_context_id) {
                srv_log(pipe->srv, DCERPC_SERVER_LOG_ERROR,
                        "AUTH3: bad auth trailer");
                pipe->auth = AUTH_FAILED;
                return;
        }
        if (auth_step(pipe, pdu + t + SEC_TRAILER, auth_len, &out,
                      &out_len) > 0) {
                pipe->auth = AUTH_FAILED;
        }
        free(out);
}
#endif /* HAVE_GSSAPI */

const char *
dcerpc_server_pipe_get_principal(struct dcerpc_server_pipe *pipe _U_)
{
#ifdef HAVE_GSSAPI
        if (pipe->auth == AUTH_DONE) {
                return dcerpc_gss_principal(pipe->gss);
        }
#endif
        return NULL;
}

const char *
dcerpc_server_pipe_get_local_user(struct dcerpc_server_pipe *pipe _U_)
{
#ifdef HAVE_GSSAPI
        if (pipe->auth == AUTH_DONE) {
                return dcerpc_gss_local_user(pipe->gss);
        }
#endif
        return NULL;
}

/* What one presentation context of a BIND offers */
struct ctx_offer {
        int valid;                      /* 0 if past the end of the PDU */
        uint16_t id;
        p_syntax_id_t abstract;
        struct server_iface *iface;     /* NULL if not served */
        int btfn;                       /* bind time feature negotiation */
        int ndr64;                      /* best served syntax, or -1 */
};

static void
read_offer(struct dcerpc_server_pipe *pipe, const uint8_t *ctx,
           uint8_t n_ts, int le, struct ctx_offer *off)
{
        p_syntax_id_t ts;
        uint32_t ndr32 = le ? DCERPC_SERVER_NDR32_LE : DCERPC_SERVER_NDR32_BE;
        uint32_t ndr64 = le ? DCERPC_SERVER_NDR64_LE : DCERPC_SERVER_NDR64_BE;
        int j, found32 = 0, found64 = 0;

        off->valid = 1;
        off->id = get16(ctx, le);
        off->ndr64 = -1;
        get_syntax(ctx + 4, le, &off->abstract);
        for (j = 0; j < n_ts; j++) {
                get_syntax(ctx + 24 + 20 * j, le, &ts);
                if (ts.uuid.v1 == BTFN_V1 && ts.uuid.v2 == BTFN_V2 &&
                    ts.uuid.v3 == BTFN_V3 && ts.vers == 1) {
                        off->btfn = 1;
                }
                if (syntax_equal(&ts, &ndr32_syntax)) {
                        found32 = 1;
                }
                if (syntax_equal(&ts, &ndr64_syntax)) {
                        found64 = 1;
                }
        }
        off->iface = find_iface(pipe->srv, &off->abstract);
        if (off->iface == NULL) {
                return;
        }
        if (found64 && (off->iface->flavors & ndr64)) {
                off->ndr64 = 1;
        } else if (found32 && (off->iface->flavors & ndr32)) {
                off->ndr64 = 0;
        }
}

/*
 * The result for presentation context i of n. An interface is accepted in
 * one context only: Windows clients offer NDR32 and NDR64 in contexts
 * of their own, and close the pipe if both are accepted. The context
 * accepted is the first with NDR64, if the interface allows that, else
 * the first with NDR32; the others for that interface are rejected as
 * Windows does, with their transfer syntaxes not supported.
 */
static void
negotiate_context(struct dcerpc_server_pipe *pipe,
                  const struct ctx_offer *offers, int n, int i, int le,
                  uint8_t *res)
{
        const struct ctx_offer *off = &offers[i];
        const struct pres_context *bound;
        char name[64];
        int j, best = i;

        if (off->btfn) {
                /* we support none of the features */
                put16(res, RESULT_NEGOTIATE_ACK);
                put16(res + 2, 0);
                return;
        }

        put16(res, RESULT_PROVIDER_REJECTION);
        syntax_str(&off->abstract, name, sizeof(name));
        /*
         * A context already negotiated keeps what it was given: offering
         * it again is acknowledged, for another interface rejected.
         */
        bound = find_context(pipe, off->id);
        if (bound != NULL) {
                if (bound->iface == off->iface) {
                        put16(res, RESULT_ACCEPTANCE);
                        put_syntax(res + 4, bound->ndr64 ? &ndr64_syntax :
                                   &ndr32_syntax);
                } else {
                        srv_log(pipe->srv, DCERPC_SERVER_LOG_INFO,
                                "BIND: context %u is already bound, not "
                                "to %s", off->id, name);
                        put16(res + 2, REASON_NOT_SPECIFIED);
                }
                return;
        }
        if (off->iface == NULL) {
                srv_log(pipe->srv, DCERPC_SERVER_LOG_INFO,
                        "BIND: interface %s is not served", name);
                put16(res + 2, REASON_ABSTRACT_SYNTAX_NOT_SUPPORTED);
                return;
        }
        if (off->ndr64 < 0) {
                srv_log(pipe->srv, DCERPC_SERVER_LOG_INFO,
                        "BIND: interface %s: none of the client's transfer "
                        "syntaxes is served in %s", name,
                        le ? "little-endian" : "big-endian");
                put16(res + 2, REASON_TRANSFER_SYNTAXES_NOT_SUPPORTED);
                return;
        }
        for (j = 0; j < n; j++) {
                if (j == i || !offers[j].valid || offers[j].btfn ||
                    offers[j].iface != off->iface) {
                        continue;
                }
                if (offers[j].ndr64 > offers[best].ndr64 ||
                    (offers[j].ndr64 == offers[best].ndr64 && j < best)) {
                        best = j;
                }
        }
        if (best != i) {
                srv_log(pipe->srv, DCERPC_SERVER_LOG_DEBUG,
                        "BIND: interface %s: context %u not accepted, "
                        "context %u is", name, off->id, offers[best].id);
                put16(res + 2, REASON_TRANSFER_SYNTAXES_NOT_SUPPORTED);
                return;
        }
        if (add_context(pipe, off->id, off->iface, off->ndr64) == 0) {
                put16(res, RESULT_ACCEPTANCE);
                put_syntax(res + 4, off->ndr64 ? &ndr64_syntax :
                           &ndr32_syntax);
                srv_log(pipe->srv, DCERPC_SERVER_LOG_DEBUG,
                        "BIND: interface %s, %s", name,
                        flavor_str(off->ndr64, le));
        }
}

static int
process_bind(struct dcerpc_server_pipe *pipe, const uint8_t *pdu, size_t len,
             int le)
{
        int alter = pdu[2] == PTYPE_ALTER_CONTEXT;
        uint32_t call_id = get32(pdu + 12, le);
        uint16_t max_xmit, max_recv;
        uint32_t assoc;
        uint8_t n_ctx;
        size_t pos, o, sec_len;
        char sec_addr[128];
        struct ctx_offer *offers;
        uint8_t *token = NULL;
        size_t token_len = 0, auth_size = 0;
        uint8_t *p;
        int i;

        if (len < COMMON_HDR + 12) {
                srv_log(pipe->srv, DCERPC_SERVER_LOG_ERROR,
                        "BIND: PDU too short (%zu bytes)", len);
                return -1;
        }
        /*
         * Our max_xmit may not exceed the client's max_recv, and our
         * max_recv need not exceed its max_xmit.
         */
        max_xmit = get16(pdu + COMMON_HDR + 2, le);
        max_recv = get16(pdu + COMMON_HDR, le);
        if (max_xmit < COMMON_HDR + RESPONSE_HDR + 8 || max_xmit > MAX_FRAG) {
                max_xmit = MAX_FRAG;
        }
        if (max_recv == 0 || max_recv > MAX_FRAG) {
                max_recv = MAX_FRAG;
        }
        if (pipe->srv->max_xmit && max_xmit > pipe->srv->max_xmit) {
                max_xmit = pipe->srv->max_xmit;
        }
        assoc = get32(pdu + COMMON_HDR + 4, le);
        n_ctx = pdu[COMMON_HDR + 8];
#ifdef HAVE_GSSAPI
        if (pipe->srv->kerberos) {
                int nak = 0;

                if (bind_auth(pipe, pdu, &len, le, alter, &nak, &token,
                              &token_len)) {
                        return -1;
                }
                if (nak) {
                        return queue_bind_nak(pipe, call_id, (uint16_t)nak);
                }
                if (token) {
                        auth_size = SEC_TRAILER + token_len;
                }
        }
#endif
        /*
         * Each context takes at least 24 bytes of the PDU and gets a
         * 24-byte result: do not answer for contexts that can not be
         * there, so a short BIND can not ask for a long BIND_ACK.
         */
        if (n_ctx > (len - (COMMON_HDR + 12)) / 24) {
                n_ctx = (uint8_t)((len - (COMMON_HDR + 12)) / 24);
        }

        if (alter) {
                sec_addr[0] = '\0';
                sec_len = 0;
        } else {
                if (pipe->srv->tcp_port) {
                        snprintf(sec_addr, sizeof(sec_addr), "%u",
                                 pipe->srv->tcp_port);
                } else {
                        snprintf(sec_addr, sizeof(sec_addr), "\\PIPE\\%s",
                                 pipe->srv->pipe_name);
                }
                sec_len = strlen(sec_addr) + 1;
        }
        /* header, frag sizes, assoc, sec_addr, pad, n_results, results */
        o = COMMON_HDR + 8 + 2 + sec_len;
        o = (o + 3) & ~(size_t)3;
        offers = calloc(n_ctx ? n_ctx : 1, sizeof(*offers));
        if (offers == NULL) {
                free(token);
                return -1;
        }
        p = o + 4 + 24 * (size_t)n_ctx + auth_size > MAX_FRAG ? NULL :
                out_reserve(pipe, o + 4 + 24 * (size_t)n_ctx + auth_size);
        if (p == NULL) {
                free(token);
                free(offers);
                return -1;
        }
        if (!alter) {
                pipe->max_xmit = max_xmit;
        }
        put_common(p, alter ? PTYPE_ALTER_CONTEXT_RESP : PTYPE_BIND_ACK,
                   PFC_FIRST_FRAG | PFC_LAST_FRAG,
                   (uint16_t)(o + 4 + 24 * n_ctx + auth_size), call_id);
        if (token) {
                /* no padding: the results end on a multiple of 4 */
                if (pipe->header_sign) {
                        p[3] |= PFC_SUPPORT_HEADER_SIGN;
                }
                put16(p + 10, (uint16_t)token_len);
                memcpy(put_sec_trailer(pipe, p + o + 4 + 24 * n_ctx, 0),
                       token, token_len);
                free(token);
        }
        put16(p + COMMON_HDR, pipe->max_xmit ? pipe->max_xmit : max_xmit);
        put16(p + COMMON_HDR + 2, max_recv);
        put32(p + COMMON_HDR + 4, assoc ? assoc : ASSOC_GROUP);
        put16(p + COMMON_HDR + 8, (uint16_t)sec_len);
        memcpy(p + COMMON_HDR + 10, sec_addr, sec_len);
        p[o] = n_ctx;

        /* all the offers first: which context gets an interface */
        pos = COMMON_HDR + 12;
        for (i = 0; i < n_ctx; i++) {
                uint8_t n_ts;

                if (pos + 24 > len) {
                        break;
                }
                n_ts = pdu[pos + 2];
                if (pos + 24 + 20 * (size_t)n_ts > len) {
                        break;
                }
                read_offer(pipe, pdu + pos, n_ts, le, &offers[i]);
                pos += 24 + 20 * (size_t)n_ts;
        }
        for (i = 0; i < n_ctx; i++) {
                uint8_t *res = p + o + 4 + 24 * i;

                if (!offers[i].valid) {
                        srv_log(pipe->srv, DCERPC_SERVER_LOG_ERROR,
                                "BIND: context %d is past the end of the "
                                "PDU", i);
                        put16(res, RESULT_PROVIDER_REJECTION);
                        continue;
                }
                negotiate_context(pipe, offers, n_ctx, i, le, res);
        }
        free(offers);
        return 0;
}

/* ------------------------------------------------------------------ */
/* Calls                                                               */
/* ------------------------------------------------------------------ */

uint16_t
dcerpc_server_call_opnum(struct dcerpc_server_call *call)
{
        return call->opnum;
}

const p_syntax_id_t *
dcerpc_server_call_interface(struct dcerpc_server_call *call)
{
        return &call->iface->syntax;
}

const uint8_t *
dcerpc_server_call_stub(struct dcerpc_server_call *call, size_t *len)
{
        *len = call->stub_len;
        return call->stub;
}

uint32_t
dcerpc_server_call_flags(struct dcerpc_server_call *call)
{
        return call->flags;
}

uint32_t
dcerpc_server_call_reply_flags(struct dcerpc_server_call *call)
{
        return call->reply_flags;
}

struct dcerpc_server_pipe *
dcerpc_server_call_get_pipe(struct dcerpc_server_call *call)
{
        return call->pipe;
}

static void
call_free(struct dcerpc_server_call *call)
{
        struct dcerpc_server_call **cp;

        if (call->pipe) {
                for (cp = &call->pipe->calls; *cp; cp = &(*cp)->next) {
                        if (*cp == call) {
                                *cp = call->next;
                                break;
                        }
                }
        }
        free(call->stub);
        free(call);
}

int
dcerpc_server_call_reply(struct dcerpc_server_call *call,
                         const uint8_t *stub, size_t len)
{
        int rc = 0;

        if (call->pipe) {
                rc = queue_response(call->pipe, call->call_id,
                                    call->context_id, stub, len);
        }
        call_free(call);
        return rc;
}

int
dcerpc_server_call_fault(struct dcerpc_server_call *call, uint32_t status)
{
        int rc = 0;

        if (call->pipe) {
                rc = queue_fault(call->pipe, call->call_id, call->context_id,
                                 status);
        }
        call_free(call);
        return rc;
}

static const struct dcerpc_procedure *
find_proc(const struct dcerpc_procedure *procs, uint16_t opnum)
{
        for (; procs->name && procs->opnum >= 0; procs++) {
                if (procs->opnum == opnum) {
                        return procs;
                }
        }
        return NULL;
}

static const struct dcerpc_stub *
find_stub(const struct dcerpc_stub *stubs, uint16_t opnum)
{
        for (; stubs->name && stubs->opnum >= 0; stubs++) {
                if (stubs->opnum == opnum) {
                        return stubs;
                }
        }
        return NULL;
}

/*
 * Decode the request with the interface's coder, run the stub and encode
 * its reply.
 */
static int
dispatch_coders(struct dcerpc_server_call *call)
{
        struct dcerpc_server *srv = call->pipe->srv;
        struct dcerpc_context *dce = srv->dce;
        const struct dcerpc_procedure *proc;
        const struct dcerpc_stub *stub;
        struct dcerpc_pdu *req_pdu, *rep_pdu;
        struct dcerpc_iovec iov;
        void *req, *rep;
        int rc, status;

        proc = find_proc(call->iface->procs, call->opnum);
        stub = find_stub(call->iface->stubs, call->opnum);
        if (proc == NULL || stub == NULL || stub->fn == NULL) {
                srv_log(srv, DCERPC_SERVER_LOG_INFO,
                        "opnum %u%s%s%s is not implemented", call->opnum,
                        proc ? " (" : "", proc ? proc->name : "",
                        proc ? ")" : "");
                return dcerpc_server_call_fault(call,
                                                DCERPC_FAULT_OP_RNG_ERROR);
        }
        srv_log(srv, DCERPC_SERVER_LOG_DEBUG, "%s (opnum %u)", proc->name,
                call->opnum);

        req_pdu = dcerpc_allocate_pdu(dce, DCERPC_DECODE | ENCODING_NDR |
                                      call->flags, proc->req_size);
        if (req_pdu == NULL) {
                srv_log(srv, DCERPC_SERVER_LOG_ERROR, "%s: out of memory",
                        proc->name);
                return dcerpc_server_call_fault(call,
                                                DCERPC_FAULT_REMOTE_NO_MEMORY);
        }
        dcerpc_pdu_set_server_call(req_pdu, call);
        req = dcerpc_get_pdu_payload(req_pdu);
        iov = (struct dcerpc_iovec){
                .buf = call->stub,
                .max_offset = call->stub_len,
        };
        if (dcerpc_do_coder("Request", dce, req_pdu, &iov, req,
                            proc->req_coder)) {
                const char *err = dcerpc_get_error(dce);

                srv_log(srv, DCERPC_SERVER_LOG_ERROR,
                        "%s: the request (%zu bytes, %s) does not decode%s%s",
                        proc->name, call->stub_len,
                        flavor_str(!!(call->flags & DCERPC_NDR64),
                                   !(call->flags & DCERPC_BIG_ENDIAN)),
                        err && *err ? ": " : "", err ? err : "");
                if (log_on(srv, DCERPC_SERVER_LOG_DEBUG)) {
                        log_hex(srv, call->stub, call->stub_len);
                }
                dcerpc_free_pdu(dce, req_pdu);
                return dcerpc_server_call_fault(call, DCERPC_FAULT_NDR);
        }
        if (log_on(srv, DCERPC_SERVER_LOG_DEBUG)) {
                srv_log(srv, DCERPC_SERVER_LOG_DEBUG,
                        "%s request, %zu bytes of %s:", proc->name,
                        call->stub_len,
                        flavor_str(!!(call->flags & DCERPC_NDR64),
                                   !(call->flags & DCERPC_BIG_ENDIAN)));
                log_hex(srv, call->stub, call->stub_len);
                log_yaml(srv, proc->name, proc->req_coder, req, NULL);
        }

        rep = calloc(1, proc->rep_size);
        if (rep == NULL) {
                srv_log(srv, DCERPC_SERVER_LOG_ERROR, "%s: out of memory",
                        proc->name);
                dcerpc_free_pdu(dce, req_pdu);
                return dcerpc_server_call_fault(call,
                                                DCERPC_FAULT_REMOTE_NO_MEMORY);
        }
        status = stub->fn(dce, req_pdu, req, rep);
        if (status == DCERPC_SERVER_STUB_PENDING) {
                srv_log(srv, DCERPC_SERVER_LOG_DEBUG, "%s: pending",
                        proc->name);
                free(rep);
                dcerpc_free_pdu(dce, req_pdu);
                return 0;
        }
        if (status) {
                if (status < 0) {
                        srv_log(srv, DCERPC_SERVER_LOG_ERROR,
                                "%s: the stub failed", proc->name);
                } else {
                        srv_log(srv, DCERPC_SERVER_LOG_DEBUG,
                                "%s: fault 0x%08x", proc->name,
                                (unsigned int)status);
                }
                free(rep);
                dcerpc_free_pdu(dce, req_pdu);
                return dcerpc_server_call_fault(call, status < 0 ?
                                                DCERPC_FAULT_OTHER :
                                                (uint32_t)status);
        }

        rep_pdu = dcerpc_allocate_pdu(dce, DCERPC_ENCODE | ENCODING_NDR |
                                      call->reply_flags, 16);
        if (rep_pdu == NULL) {
                srv_log(srv, DCERPC_SERVER_LOG_ERROR, "%s: out of memory",
                        proc->name);
                free(rep);
                dcerpc_free_pdu(dce, req_pdu);
                return dcerpc_server_call_fault(call,
                                                DCERPC_FAULT_REMOTE_NO_MEMORY);
        }
        dcerpc_set_request(rep_pdu, req);
        /* the reply's full pointers continue after the request's */
        dcerpc_set_full_pointer_id(rep_pdu,
                                   dcerpc_get_full_pointer_id(req_pdu));
        iov = (struct dcerpc_iovec){0};
        if (dcerpc_do_coder("Response", dce, rep_pdu, &iov, rep,
                            proc->rep_coder)) {
                srv_log(srv, DCERPC_SERVER_LOG_ERROR,
                        "%s: the reply does not encode: %s", proc->name,
                        dcerpc_get_error(dce));
                rc = dcerpc_server_call_fault(call, DCERPC_FAULT_NDR);
        } else {
                if (log_on(srv, DCERPC_SERVER_LOG_DEBUG)) {
                        srv_log(srv, DCERPC_SERVER_LOG_DEBUG,
                                "%s reply, %zu bytes of %s:", proc->name,
                                iov.offset,
                                flavor_str(!!(call->reply_flags &
                                              DCERPC_NDR64), 1));
                        log_hex(srv, iov.buf, iov.offset);
                        log_yaml(srv, proc->name, proc->rep_coder, rep, req);
                }
                rc = dcerpc_server_call_reply(call, iov.buf, iov.offset);
        }
        dcerpc_free_iovec(&iov);
        dcerpc_free_pdu(dce, rep_pdu);
        free(rep);
        dcerpc_free_pdu(dce, req_pdu);
        return rc;
}

int
dcerpc_server_call_rerun(struct dcerpc_server_call *call)
{
        if (call->pipe == NULL) {
                call_free(call);
                return 0;
        }
        if (call->iface->fn) {
                return dcerpc_server_call_fault(call, DCERPC_FAULT_OTHER);
        }
        return dispatch_coders(call);
}

void
dcerpc_server_call_drop(struct dcerpc_server_call *call)
{
        call_free(call);
}

/* Dispatch a reassembled REQUEST; takes the stub */
static int
dispatch(struct dcerpc_server_pipe *pipe, uint32_t call_id,
         struct pres_context *ctx, uint16_t opnum, int le,
         uint8_t *stub, size_t stub_len)
{
        struct dcerpc_server_call *call;
        uint32_t flavor;

        flavor = ctx->ndr64 ?
                (le ? DCERPC_SERVER_NDR64_LE : DCERPC_SERVER_NDR64_BE) :
                (le ? DCERPC_SERVER_NDR32_LE : DCERPC_SERVER_NDR32_BE);
        if (!(ctx->iface->flavors & flavor)) {
                srv_log(pipe->srv, DCERPC_SERVER_LOG_ERROR,
                        "REQUEST in %s, which context %u was not bound with",
                        flavor_str(ctx->ndr64, le), ctx->id);
                free(stub);
                return queue_fault(pipe, call_id, ctx->id,
                                   DCERPC_FAULT_PROTO_ERROR);
        }

        call = calloc(1, sizeof(*call));
        if (call == NULL) {
                free(stub);
                return queue_fault(pipe, call_id, ctx->id,
                                   DCERPC_FAULT_OTHER);
        }
        call->pipe = pipe;
        call->iface = ctx->iface;
        call->call_id = call_id;
        call->context_id = ctx->id;
        call->opnum = opnum;
        call->flags = (ctx->ndr64 ? DCERPC_NDR64 : 0) |
                      (le ? 0 : DCERPC_BIG_ENDIAN);
        call->reply_flags = ctx->ndr64 ? DCERPC_NDR64 : 0;
        call->stub = stub;
        call->stub_len = stub_len;
        call->next = pipe->calls;
        pipe->calls = call;

        if (ctx->iface->fn == NULL) {
                return dispatch_coders(call);
        }
        /* a raw dispatcher may finish the call later */
        if (ctx->iface->fn(call, ctx->iface->private_data)) {
                struct dcerpc_server_call *c;

                for (c = pipe->calls; c; c = c->next) {
                        if (c == call) {
                                return dcerpc_server_call_fault(
                                        call, DCERPC_FAULT_OTHER);
                        }
                }
        }
        return 0;
}

#ifdef HAVE_GSSAPI
/*
 * A fragment of a request of a client that has authenticated: check its
 * auth trailer, and unseal the stub in place. The stub follows the first
 * hdr bytes.
 */
static int
check_request(struct dcerpc_server_pipe *pipe, uint8_t *pdu, size_t hdr,
              size_t len, int le)
{
        uint16_t auth_len = get16(pdu + 10, le);
        size_t pre = pipe->header_sign ? hdr : 0;
        size_t post = pipe->header_sign ? SEC_TRAILER : 0;
        size_t t;

        if (auth_len == 0 || hdr + SEC_TRAILER + auth_len > len) {
                srv_log(pipe->srv, DCERPC_SERVER_LOG_ERROR,
                        "REQUEST without an auth trailer from a client that "
                        "has authenticated");
                return -1;
        }
        t = len - auth_len - SEC_TRAILER;
        if (pdu[t] != DCERPC_AUTH_TYPE_KERBEROS ||
            pdu[t + 1] != pipe->auth_level ||
            get32(pdu + t + 4, le) != pipe->auth_context_id) {
                srv_log(pipe->srv, DCERPC_SERVER_LOG_ERROR,
                        "REQUEST: auth type %u level %u is not what was "
                        "negotiated", pdu[t], pdu[t + 1]);
                return -1;
        }
        if (dcerpc_gss_unprotect(pipe->gss, pipe->auth_level ==
                                 DCERPC_AUTH_LEVEL_PRIVACY, pdu + hdr - pre,
                                 pre, t - hdr, post, pdu + t + SEC_TRAILER,
                                 auth_len)) {
                srv_log(pipe->srv, DCERPC_SERVER_LOG_ERROR, "REQUEST: %s",
                        dcerpc_gss_error(pipe->gss));
                return -1;
        }
        return 0;
}
#endif

/* One REQUEST fragment; the stub is dispatched at PFC_LAST_FRAG */
static int
process_request(struct dcerpc_server_pipe *pipe, uint8_t *pdu,
                size_t len, int le)
{
        uint8_t pfc = pdu[3];
        uint16_t auth_len = get16(pdu + 10, le);
        uint32_t call_id = get32(pdu + 12, le);
        uint16_t context_id;
        size_t hdr = COMMON_HDR + REQUEST_HDR;
        size_t end = len;
        size_t stub_len;
        struct pres_context *ctx;
        uint8_t *ns;

        if (len < hdr) {
                srv_log(pipe->srv, DCERPC_SERVER_LOG_ERROR,
                        "REQUEST: PDU too short (%zu bytes)", len);
                return queue_fault(pipe, call_id, 0,
                                   DCERPC_FAULT_PROTO_ERROR);
        }
        context_id = get16(pdu + COMMON_HDR + 4, le);
        if (pfc & PFC_OBJECT_UUID) {
                hdr += 16;
                /* else stub_len below would underflow */
                if (len < hdr) {
                        srv_log(pipe->srv, DCERPC_SERVER_LOG_ERROR,
                                "REQUEST: PDU too short for its object "
                                "UUID (%zu bytes)", len);
                        return queue_fault(pipe, call_id, context_id,
                                           DCERPC_FAULT_PROTO_ERROR);
                }
        }
        if (pipe->auth == AUTH_STARTED || pipe->auth == AUTH_FAILED) {
                srv_log(pipe->srv, DCERPC_SERVER_LOG_ERROR,
                        "REQUEST: call %u: the client has not "
                        "authenticated", call_id);
                return queue_fault(pipe, call_id, context_id,
                                   DCERPC_FAULT_ACCESS_DENIED);
        }
#ifdef HAVE_GSSAPI
        if (pipe->auth == AUTH_DONE &&
            check_request(pipe, pdu, hdr, len, le)) {
                /* tampered with, or out of sequence: nothing can follow */
                return -1;
        }
#endif
        if (auth_len) {
                /* drop the sec_trailer, the auth value and the padding */
                if (len < hdr + 8 + (size_t)auth_len ||
                    pdu[len - 8 - auth_len + 2] >
                    len - 8 - auth_len - hdr) {
                        srv_log(pipe->srv, DCERPC_SERVER_LOG_ERROR,
                                "REQUEST: call %u: bad auth trailer",
                                call_id);
                        return queue_fault(pipe, call_id, context_id,
                                           DCERPC_FAULT_PROTO_ERROR);
                }
                end = len - 8 - auth_len;
                end -= pdu[end + 2];
        }
        stub_len = end - hdr;

        if (pfc & PFC_FIRST_FRAG) {
                pipe->req_active = 0;
                if (pipe->ncontexts == 0) {
                        srv_log(pipe->srv, DCERPC_SERVER_LOG_ERROR,
                                "REQUEST: call %u before BIND", call_id);
                        return queue_fault(pipe, call_id, context_id,
                                           DCERPC_FAULT_PROTO_ERROR);
                }
                if (find_context(pipe, context_id) == NULL) {
                        srv_log(pipe->srv, DCERPC_SERVER_LOG_ERROR,
                                "REQUEST: call %u on context %u, which is "
                                "not bound", call_id, context_id);
                        return queue_fault(pipe, call_id, context_id,
                                           DCERPC_FAULT_CONTEXT_MISMATCH);
                }
                pipe->req_active = 1;
                pipe->req_call_id = call_id;
                pipe->req_context_id = context_id;
                pipe->req_opnum = get16(pdu + COMMON_HDR + 6, le);
                pipe->req_little_endian = le;
                pipe->req_stub_len = 0;
        } else if (!pipe->req_active || call_id != pipe->req_call_id) {
                pipe->req_active = 0;
                srv_log(pipe->srv, DCERPC_SERVER_LOG_ERROR,
                        "REQUEST: call %u: fragment without a first "
                        "fragment", call_id);
                return queue_fault(pipe, call_id, context_id,
                                   DCERPC_FAULT_PROTO_ERROR);
        }
        if (stub_len > MAX_REQUEST_STUB - pipe->req_stub_len) {
                pipe->req_active = 0;
                srv_log(pipe->srv, DCERPC_SERVER_LOG_ERROR,
                        "REQUEST: call %u: larger than %u bytes",
                        call_id, MAX_REQUEST_STUB);
                return queue_fault(pipe, call_id, context_id,
                                   DCERPC_FAULT_PROTO_ERROR);
        }
        if (stub_len) {
                ns = realloc(pipe->req_stub, pipe->req_stub_len + stub_len);
                if (ns == NULL) {
                        pipe->req_active = 0;
                        return -1;
                }
                pipe->req_stub = ns;
                memcpy(ns + pipe->req_stub_len, pdu + hdr, stub_len);
                pipe->req_stub_len += stub_len;
        }
        if (!(pfc & PFC_LAST_FRAG)) {
                return 0;
        }
        pipe->req_active = 0;

        ctx = find_context(pipe, pipe->req_context_id);
        if (ctx == NULL) {
                srv_log(pipe->srv, DCERPC_SERVER_LOG_ERROR,
                        "REQUEST: call %u on context %u, which is not "
                        "bound", call_id, pipe->req_context_id);
                return queue_fault(pipe, call_id, context_id,
                                   DCERPC_FAULT_CONTEXT_MISMATCH);
        }
        /* the call takes the stub */
        ns = pipe->req_stub;
        pipe->req_stub = NULL;
        stub_len = pipe->req_stub_len;
        pipe->req_stub_len = 0;
        if (pipe->srv->authorize_fn) {
                uint32_t status;

                status = pipe->srv->authorize_fn(pipe,
                                pipe->srv->authorize_private);
                if (status) {
                        free(ns);
                        return queue_fault(pipe, call_id, context_id, status);
                }
        }
        return dispatch(pipe, call_id, ctx, pipe->req_opnum,
                        pipe->req_little_endian, ns, stub_len);
}

static int
process_pdu(struct dcerpc_server_pipe *pipe, uint8_t *pdu, size_t len)
{
        int le = (pdu[4] & DREP_LITTLE_ENDIAN) != 0;

        switch (pdu[2]) {
        case PTYPE_BIND:
        case PTYPE_ALTER_CONTEXT:
                return process_bind(pipe, pdu, len, le);
        case PTYPE_REQUEST:
                return process_request(pipe, pdu, len, le);
        case PTYPE_AUTH3:
#ifdef HAVE_GSSAPI
                process_auth3(pipe, pdu, len, le);
#endif
                return 0;
        case PTYPE_CO_CANCEL:
        case PTYPE_ORPHANED:
                return 0;
        default:
                srv_log(pipe->srv, DCERPC_SERVER_LOG_ERROR,
                        "unexpected PDU type %u", pdu[2]);
                return -1;
        }
}

int
dcerpc_server_pipe_write(struct dcerpc_server_pipe *pipe, const uint8_t *buf,
                         size_t len)
{
        size_t pos = 0;
        uint8_t *nb;

        if (len) {
                nb = realloc(pipe->in_buf, pipe->in_len + len);
                if (nb == NULL) {
                        return -1;
                }
                pipe->in_buf = nb;
                memcpy(nb + pipe->in_len, buf, len);
                pipe->in_len += len;
        }

        while (pipe->in_len - pos >= COMMON_HDR) {
                uint8_t *pdu = pipe->in_buf + pos;
                uint16_t frag_len = get16(pdu + 8,
                                          pdu[4] & DREP_LITTLE_ENDIAN);

                if (pdu[0] != 5 || pdu[1] > 1 || frag_len < COMMON_HDR) {
                        srv_log(pipe->srv, DCERPC_SERVER_LOG_ERROR,
                                "not DCE/RPC (version %u.%u, frag_length "
                                "%u)", pdu[0], pdu[1], frag_len);
                        pipe->in_len = 0;
                        return -1;
                }
                if (pipe->in_len - pos < frag_len) {
                        break;
                }
                if (process_pdu(pipe, pdu, frag_len)) {
                        pipe->in_len = 0;
                        return -1;
                }
                pos += frag_len;
        }
        if (pos) {
                memmove(pipe->in_buf, pipe->in_buf + pos, pipe->in_len - pos);
                pipe->in_len -= pos;
        }
        return 0;
}
