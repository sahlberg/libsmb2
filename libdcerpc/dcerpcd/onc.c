/* -*-  mode:c; tab-width:8; c-basic-offset:8; indent-tabs-mode:nil;  -*- */
/*
   Copyright (C) 2026 by Ronnie Sahlberg <ronniesahlberg@gmail.com>

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#include "onc.h"
#include "oncrpc_coder.h"
#include "pmap_coder.h"

#define RPC_VERSION     2
#define LAST_FRAG       0x80000000U
#define MAX_CALL        (1024 * 1024)
#define MAX_OUTPUT      (16 * 1024 * 1024)

/* rpcbind tells from this socket who owns a registration */
#define RPCBIND_SOCK    "/var/run/rpcbind.sock"
#define RPCBIND_TIMEOUT 5

struct onc_conn {
        struct dcerpc_context *dce;
        const struct onc_program *programs;

        /* the fragment header, and what is left of the fragment */
        uint8_t hdr[4];
        size_t hdr_len;
        uint32_t frag_left;
        int last_frag;
        /* the fragments of a call */
        uint8_t *call;
        size_t call_len;

        /* to be sent: out[out_pos..out_len) */
        uint8_t *out;
        size_t out_pos;
        size_t out_len;
};

static void
put32(uint8_t *p, uint32_t v)
{
        p[0] = (uint8_t)(v >> 24);
        p[1] = (uint8_t)(v >> 16);
        p[2] = (uint8_t)(v >> 8);
        p[3] = (uint8_t)v;
}

static uint32_t
get32(const uint8_t *p)
{
        return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 |
                (uint32_t)p[2] << 8 | p[3];
}

struct onc_conn *
onc_conn_create(const struct onc_program *programs)
{
        struct onc_conn *c = calloc(1, sizeof(*c));

        if (c == NULL) {
                return NULL;
        }
        c->programs = programs;
        c->dce = dcerpc_create_context(NULL);
        if (c->dce == NULL) {
                free(c);
                return NULL;
        }
        return c;
}

void
onc_conn_destroy(struct onc_conn *c)
{
        dcerpc_destroy_context(c->dce);
        free(c->call);
        free(c->out);
        free(c);
}

/* Queue a reply: msg, and if coder is set the results */
static int
queue_reply(struct onc_conn *c, struct oncrpc_rpc_msg *msg,
            dcerpc_coder coder, void *req, void *rep)
{
        struct dcerpc_iovec iov = { 0 };
        struct dcerpc_pdu *pdu;
        uint8_t *out;
        int rc = -1;

        pdu = dcerpc_allocate_pdu(c->dce, DCERPC_ENCODE | ENCODING_XDR, 16);
        if (pdu == NULL) {
                return -1;
        }
        dcerpc_set_request(pdu, req);
        if (dcerpc_do_coder("ONC-RPC", c->dce, pdu, &iov, msg,
                            oncrpc_rpc_msg_coder) ||
            (coder && dcerpc_do_coder("Response", c->dce, pdu, &iov, rep,
                                      coder))) {
                goto out;
        }
        if (c->out_len + 4 + iov.offset > MAX_OUTPUT) {
                goto out;
        }
        out = realloc(c->out, c->out_len + 4 + iov.offset);
        if (out == NULL) {
                goto out;
        }
        c->out = out;
        put32(out + c->out_len, LAST_FRAG | (uint32_t)iov.offset);
        memcpy(out + c->out_len + 4, iov.buf, iov.offset);
        c->out_len += 4 + iov.offset;
        rc = 0;
 out:
        dcerpc_free_iovec(&iov);
        dcerpc_free_pdu(c->dce, pdu);
        return rc;
}

static int
queue_accepted(struct onc_conn *c, struct oncrpc_rpc_msg *msg, uint32_t stat)
{
        msg->rbody.areply.stat = stat;
        return queue_reply(c, msg, NULL, NULL, NULL);
}

static int
queue_auth_error(struct onc_conn *c, struct oncrpc_rpc_msg *msg,
                 uint32_t stat)
{
        msg->rbody.stat = ONCRPC_MSG_DENIED;
        msg->rbody.rreply.stat = ONCRPC_AUTH_ERROR;
        msg->rbody.rreply.auth_stat = stat;
        return queue_reply(c, msg, NULL, NULL, NULL);
}

/* Decode the arguments, run the stub and queue its results */
static int
run_stub(struct onc_conn *c, struct oncrpc_rpc_msg *msg,
         const struct dcerpc_procedure *proc, const struct dcerpc_stub *stub,
         struct dcerpc_iovec *iov)
{
        struct dcerpc_pdu *pdu;
        void *req, *rep;
        int rc;

        pdu = dcerpc_allocate_pdu(c->dce, DCERPC_DECODE | ENCODING_XDR,
                                  proc->req_size);
        rep = calloc(1, proc->rep_size);
        if (pdu == NULL || rep == NULL) {
                rc = queue_accepted(c, msg, ONCRPC_SYSTEM_ERR);
                goto out;
        }
        req = dcerpc_get_pdu_payload(pdu);
        if (dcerpc_do_coder("Request", c->dce, pdu, iov, req,
                            proc->req_coder) ||
            iov->offset != iov->max_offset) {
                rc = queue_accepted(c, msg, ONCRPC_GARBAGE_ARGS);
                goto out;
        }
        if (stub->fn(c->dce, pdu, req, rep) != 0) {
                rc = queue_accepted(c, msg, ONCRPC_SYSTEM_ERR);
                goto out;
        }
        msg->rbody.areply.stat = ONCRPC_SUCCESS;
        rc = queue_reply(c, msg, proc->rep_coder, req, rep);
        if (rc) {
                fprintf(stderr, "%s: no reply in XDR: %s\n", proc->name,
                        dcerpc_get_error(c->dce));
                rc = queue_accepted(c, msg, ONCRPC_SYSTEM_ERR);
        }
 out:
        free(rep);
        if (pdu) {
                dcerpc_free_pdu(c->dce, pdu);
        }
        return rc;
}

/* A complete call. Returns -1 if it is not one, or can not be answered. */
static int
handle_call(struct onc_conn *c, int allowed)
{
        struct dcerpc_iovec iov = {
                .buf = c->call, .max_offset = c->call_len
        };
        const struct onc_program *p, *prog = NULL;
        const struct dcerpc_procedure *proc;
        const struct dcerpc_stub *stub;
        struct oncrpc_rpc_msg call, msg;
        struct oncrpc_mismatch_info vers = { UINT32_MAX, 0 };
        struct dcerpc_pdu *pdu;
        uint32_t flavor;
        int rc;

        memset(&call, 0, sizeof(call));
        memset(&msg, 0, sizeof(msg));
        pdu = dcerpc_allocate_pdu(c->dce, DCERPC_DECODE | ENCODING_XDR, 16);
        if (pdu == NULL) {
                return -1;
        }
        rc = dcerpc_do_coder("ONC-RPC", c->dce, pdu, &iov, &call,
                             oncrpc_rpc_msg_coder);
        flavor = call.cbody.cred.flavor;
        /* the body of the credential goes with it, and is not used */
        dcerpc_free_pdu(c->dce, pdu);
        if (rc || call.type != ONCRPC_CALL) {
                return -1;
        }

        msg.xid = call.xid;
        msg.type = ONCRPC_REPLY;
        msg.rbody.stat = ONCRPC_MSG_ACCEPTED;
        if (call.cbody.rpcvers != RPC_VERSION) {
                msg.rbody.stat = ONCRPC_MSG_DENIED;
                msg.rbody.rreply.stat = ONCRPC_RPC_MISMATCH;
                msg.rbody.rreply.mismatch_info.low = RPC_VERSION;
                msg.rbody.rreply.mismatch_info.high = RPC_VERSION;
                return queue_reply(c, &msg, NULL, NULL, NULL);
        }
        for (p = c->programs; p->procs; p++) {
                if (p->program != call.cbody.prog) {
                        continue;
                }
                if (p->version == call.cbody.vers) {
                        prog = p;
                }
                vers.low = p->version < vers.low ? p->version : vers.low;
                vers.high = p->version > vers.high ? p->version : vers.high;
        }
        if (prog == NULL) {
                if (vers.low > vers.high) {
                        return queue_accepted(c, &msg, ONCRPC_PROG_UNAVAIL);
                }
                msg.rbody.areply.mismatch_info = vers;
                return queue_accepted(c, &msg, ONCRPC_PROG_MISMATCH);
        }

        for (proc = prog->procs; proc->name; proc++) {
                if ((uint32_t)proc->opnum == call.cbody.proc) {
                        break;
                }
        }
        for (stub = prog->stubs; stub->name; stub++) {
                if ((uint32_t)stub->opnum == call.cbody.proc) {
                        break;
                }
        }
        /* Every program has the NULL procedure, also if the IDL does not */
        if (call.cbody.proc == 0 && proc->name == NULL) {
                return queue_accepted(c, &msg, ONCRPC_SUCCESS);
        }
        /* Anyone can claim to be any user with AUTH_SYS: it is nobody too */
        if (flavor != ONCRPC_AUTH_NONE && flavor != ONCRPC_AUTH_SYS) {
                return queue_auth_error(c, &msg, ONCRPC_AUTH_REJECTEDCRED);
        }
        if (!allowed) {
                return queue_auth_error(c, &msg, ONCRPC_AUTH_TOOWEAK);
        }
        if (proc->name == NULL || stub->name == NULL || stub->fn == NULL) {
                return queue_accepted(c, &msg, ONCRPC_PROC_UNAVAIL);
        }
        return run_stub(c, &msg, proc, stub, &iov);
}

int
onc_conn_write(struct onc_conn *c, const uint8_t *data, size_t len,
               int allowed)
{
        while (len) {
                size_t n;

                if (c->hdr_len < 4) {
                        c->hdr[c->hdr_len++] = *data++;
                        len--;
                        if (c->hdr_len < 4) {
                                continue;
                        }
                        c->frag_left = get32(c->hdr) & ~LAST_FRAG;
                        c->last_frag = (get32(c->hdr) & LAST_FRAG) != 0;
                        if (c->frag_left > MAX_CALL - c->call_len) {
                                return -1;
                        }
                }
                n = c->frag_left < len ? c->frag_left : len;
                if (n) {
                        uint8_t *call = realloc(c->call, c->call_len + n);

                        if (call == NULL) {
                                return -1;
                        }
                        memcpy(call + c->call_len, data, n);
                        c->call = call;
                        c->call_len += n;
                        c->frag_left -= (uint32_t)n;
                        data += n;
                        len -= n;
                }
                if (c->frag_left == 0) {
                        c->hdr_len = 0;
                        if (c->last_frag) {
                                if (handle_call(c, allowed)) {
                                        return -1;
                                }
                                c->call_len = 0;
                        }
                }
        }
        return 0;
}

size_t
onc_conn_read(struct onc_conn *c, uint8_t *buf, size_t max)
{
        size_t n = c->out_len - c->out_pos;

        if (n > max) {
                n = max;
        }
        if (n) {
                memcpy(buf, c->out + c->out_pos, n);
                c->out_pos += n;
        }
        if (c->out_pos == c->out_len) {
                free(c->out);
                c->out = NULL;
                c->out_pos = c->out_len = 0;
        }
        return n;
}

/* ------------------------------------------------------------------ */
/* The portmapper                                                      */
/* ------------------------------------------------------------------ */

static int
xfer(int fd, uint8_t *buf, size_t len, int sending)
{
        while (len) {
                ssize_t n = sending ? send(fd, buf, len, MSG_NOSIGNAL) :
                        recv(fd, buf, len, 0);

                if (n < 0 && errno == EINTR) {
                        continue;
                }
                if (n <= 0) {
                        return -1;
                }
                buf += n;
                len -= (size_t)n;
        }
        return 0;
}

/* Connect to rpcbind */
static int
rpcbind_connect(void)
{
        struct sockaddr_un addr = { .sun_family = AF_UNIX };
        struct timeval tv = { .tv_sec = RPCBIND_TIMEOUT };
        int fd;

        strcpy(addr.sun_path, RPCBIND_SOCK);
        fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) {
                return -1;
        }
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (connect(fd, (struct sockaddr *)&addr, sizeof(addr))) {
                close(fd);
                return -1;
        }
        return fd;
}

/*
 * SET or UNSET, which have the same arguments and result. Returns the
 * result, or -1 if there is none.
 */
static int
rpcbind_call(int fd, uint32_t proc, struct pmap4_rpcb *rpcb)
{
        struct dcerpc_context *dce = dcerpc_create_context(NULL);
        struct pmap4_SET_req req = { .rpcb = *rpcb };
        struct pmap4_SET_rep rep = { 0 };
        struct oncrpc_rpc_msg msg, rmsg;
        struct dcerpc_iovec iov = { 0 };
        struct dcerpc_pdu *pdu = NULL;
        uint8_t hdr[4], buf[256];
        uint32_t len;
        int rc = -1;

        if (dce == NULL) {
                return -1;
        }
        memset(&msg, 0, sizeof(msg));
        memset(&rmsg, 0, sizeof(rmsg));
        msg.xid = proc;
        msg.type = ONCRPC_CALL;
        msg.cbody.rpcvers = RPC_VERSION;
        msg.cbody.prog = pmap4_PROGRAM;
        msg.cbody.vers = pmap4_interface.vers;
        msg.cbody.proc = proc;
        pdu = dcerpc_allocate_pdu(dce, DCERPC_ENCODE | ENCODING_XDR, 16);
        if (pdu == NULL ||
            dcerpc_do_coder("ONC-RPC", dce, pdu, &iov, &msg,
                            oncrpc_rpc_msg_coder) ||
            dcerpc_do_coder("Request", dce, pdu, &iov, &req,
                            pmap4_SET_req_coder)) {
                goto out;
        }
        put32(hdr, LAST_FRAG | (uint32_t)iov.offset);
        if (xfer(fd, hdr, 4, 1) || xfer(fd, iov.buf, iov.offset, 1) ||
            xfer(fd, hdr, 4, 0)) {
                goto out;
        }
        /* A boolean after the reply header: always one small fragment */
        len = get32(hdr) & ~LAST_FRAG;
        if (!(get32(hdr) & LAST_FRAG) || len > sizeof(buf) ||
            xfer(fd, buf, len, 0)) {
                goto out;
        }
        dcerpc_free_pdu(dce, pdu);
        dcerpc_free_iovec(&iov);
        iov.buf = buf;
        iov.max_offset = len;
        pdu = dcerpc_allocate_pdu(dce, DCERPC_DECODE | ENCODING_XDR, 16);
        if (pdu == NULL ||
            dcerpc_do_coder("ONC-RPC", dce, pdu, &iov, &rmsg,
                            oncrpc_rpc_msg_coder) ||
            rmsg.xid != msg.xid || rmsg.type != ONCRPC_REPLY ||
            rmsg.rbody.stat != ONCRPC_MSG_ACCEPTED ||
            rmsg.rbody.areply.stat != ONCRPC_SUCCESS ||
            dcerpc_do_coder("Response", dce, pdu, &iov, &rep,
                            pmap4_SET_rep_coder)) {
                goto out;
        }
        rc = rep.result != 0;
 out:
        if (pdu) {
                dcerpc_free_pdu(dce, pdu);
        }
        dcerpc_free_iovec(&iov);
        dcerpc_destroy_context(dce);
        return rc;
}

int
onc_unregister(uint32_t program, uint32_t version, const char **error)
{
        /* no netid: from every transport */
        struct pmap4_rpcb rpcb = {
                .r_prog = program, .r_vers = version,
                .r_netid = "", .r_addr = "", .r_owner = "",
        };
        int fd = rpcbind_connect();
        int rc;

        if (fd < 0) {
                *error = strerror(errno);
                return -1;
        }
        rc = rpcbind_call(fd, PMAP4_UNSET, &rpcb);
        close(fd);
        *error = rc < 0 ? "no answer" : "refused";
        return rc == 1 ? 0 : -1;
}

int
onc_register(uint32_t program, uint32_t version, uint16_t port, int ipv6,
             const char **error)
{
        char addr4[32], addr6[32];
        struct pmap4_rpcb rpcb = {
                .r_prog = program, .r_vers = version,
                .r_netid = "tcp", .r_addr = addr4, .r_owner = "",
        };
        int fd, rc;

        /* one that was left when we did not exit normally */
        (void)onc_unregister(program, version, error);

        fd = rpcbind_connect();
        if (fd < 0) {
                *error = strerror(errno);
                return -1;
        }
        /* a universal address: the port as two more bytes */
        snprintf(addr4, sizeof(addr4), "0.0.0.0.%u.%u", port >> 8,
                 port & 0xff);
        snprintf(addr6, sizeof(addr6), "::.%u.%u", port >> 8, port & 0xff);
        rc = rpcbind_call(fd, PMAP4_SET, &rpcb);
        if (rc == 1 && ipv6) {
                rpcb.r_netid = "tcp6";
                rpcb.r_addr = addr6;
                rc = rpcbind_call(fd, PMAP4_SET, &rpcb);
        }
        close(fd);
        *error = rc < 0 ? "no answer" : "refused";
        return rc == 1 ? 0 : -1;
}
