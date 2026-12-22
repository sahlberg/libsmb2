/* -*-  mode:c; tab-width:8; c-basic-offset:8; indent-tabs-mode:nil;  -*- */
/*
   Copyright (C) 2026 by Ronnie Sahlberg <ronniesahlberg@gmail.com>

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/

/*
 * The TCP transport, on the loopback interface: the server is libdcerpc's
 * own runtime (dcerpc/server.h) or one that misbehaves, run from the same
 * loop as the client. The endpoint mapper has a privileged port, so the
 * test provides connect() and sends what is for port 135 to its own.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <dcerpc/dcerpc.h>
#include <dcerpc/epm.h>
#include <dcerpc/server.h>

static int failures;

#define CHECK(cond) do {                                                \
                if (!(cond)) {                                          \
                        printf("  FAIL %s:%d: %s\n", __FILE__,          \
                               __LINE__, #cond);                        \
                        failures++;                                     \
                }                                                       \
        } while (0)

static p_syntax_id_t echo_syntax = {
        { 0x11223344, 0x5566, 0x7788,
          { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00 } }, 1, 0
};

/* ------------------------------------------------------- the server */

enum mode {
        MODE_SERVE,     /* answer, as fast as the socket takes it */
        MODE_DRIBBLE,   /* answer a byte at a time */
        MODE_SILENT,    /* never answer */
        MODE_NAK,       /* refuse the BIND */
        MODE_CLOSE,     /* answer the BIND, close on the first call */
        MODE_GARBAGE,   /* answer the first call with something else */
        MODE_WRONG_CALL /* ... with a reply to another call */
};

struct listener {
        int fd;
        uint16_t port;
        struct dcerpc_server *srv;
        enum mode mode;
        /* one client at a time */
        int conn;
        struct dcerpc_server_pipe *pipe;
        int writes;
        uint8_t out[65536];
        size_t out_len, out_pos;
};

static struct listener echo, epm;
static uint16_t mapped_port;    /* what the endpoint mapper answers */
static int calls_seen;

int
connect(int fd, const struct sockaddr *sa, socklen_t len)
{
        static int (*real)(int, const struct sockaddr *, socklen_t);
        struct sockaddr_in in;

        if (real == NULL) {
                *(void **)(&real) = dlsym(RTLD_NEXT, "connect");
        }
        if (sa->sa_family == AF_INET) {
                memcpy(&in, sa, sizeof(in));
                if (in.sin_port == htons(135)) {
                        in.sin_port = htons(epm.port);
                        return real(fd, (struct sockaddr *)&in, sizeof(in));
                }
        }
        return real(fd, sa, len);
}

static int
echo_dispatch(struct dcerpc_server_call *call, void *private_data _U_)
{
        size_t len;
        const uint8_t *stub = dcerpc_server_call_stub(call, &len);

        calls_seen++;
        return dcerpc_server_call_reply(call, stub, len);
}

/* ept_map: answer with the caller's tower, if mapped_port the port in it */
static int
map_stub(struct dcerpc_context *dce _U_, struct dcerpc_pdu *pdu, void *req_,
         void *rep_)
{
        struct epm_Map_req *req = req_;
        struct epm_Map_rep *rep = rep_;
        static const uint8_t head[21] = {
                5, 0, 19, 0, 0x0d, 0x44, 0x33, 0x22, 0x11, 0x66, 0x55,
                0x88, 0x77, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00
        };
        struct epm_twr_t *t;

        CHECK(req->MapTower != NULL && req->MapTower->TowerLength == 75 &&
              !memcmp(req->MapTower->TowerOctetString, head, sizeof(head)));
        if (mapped_port == 0) {
                rep->status = EPM_STATUS_NO_MORE_ENTRIES;
                return 0;
        }
        t = dcerpc_alloc_data(pdu, sizeof(*t));
        rep->Towers = dcerpc_alloc_data(pdu, sizeof(*rep->Towers));
        t->TowerLength = 75;
        t->TowerOctetString = dcerpc_alloc_data(pdu, 75);
        memcpy(t->TowerOctetString, req->MapTower->TowerOctetString, 75);
        t->TowerOctetString[64] = (uint8_t)(mapped_port >> 8);
        t->TowerOctetString[65] = (uint8_t)mapped_port;
        /* An address the client must not follow: 192.0.2.1 */
        memcpy(t->TowerOctetString + 71, "\xc0\x00\x02\x01", 4);
        rep->Towers[0] = t;
        rep->NumTowers = 1;
        return 0;
}

static const struct dcerpc_stub epm_stubs[] = {
        { EPM_MAP, "Map", map_stub },
        { 0, NULL, NULL }
};

static void
listener_open(struct listener *l, const char *name)
{
        struct sockaddr_in sin;
        socklen_t len = sizeof(sin);

        memset(l, 0, sizeof(*l));
        l->conn = -1;
        l->fd = socket(AF_INET, SOCK_STREAM, 0);
        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (bind(l->fd, (struct sockaddr *)&sin, sizeof(sin)) ||
            listen(l->fd, 5) ||
            getsockname(l->fd, (struct sockaddr *)&sin, &len)) {
                perror("listen");
                exit(1);
        }
        fcntl(l->fd, F_SETFL, O_NONBLOCK);
        l->port = ntohs(sin.sin_port);
        l->srv = dcerpc_server_create(name);
}

static void
listener_drop(struct listener *l)
{
        if (l->conn != -1) {
                close(l->conn);
                dcerpc_server_pipe_destroy(l->pipe);
        }
        l->conn = -1;
        l->pipe = NULL;
        l->writes = 0;
        l->out_len = l->out_pos = 0;
}

static void
listener_send(struct listener *l, const void *buf, size_t len)
{
        CHECK(send(l->conn, buf, len, MSG_NOSIGNAL) == (ssize_t)len);
}

/* What there is to do for a listener, without waiting */
static void
listener_run(struct listener *l)
{
        static const uint8_t nak[24] = {
                5, 0, 13, 3, 0x10, 0, 0, 0, 24, 0, 0, 0, 2, 0, 0, 0,
                8, 0
        };
        uint8_t buf[65536], reply[64];
        ssize_t n;
        size_t max;

        if (l->conn == -1) {
                l->conn = accept(l->fd, NULL, NULL);
                if (l->conn == -1) {
                        return;
                }
                fcntl(l->conn, F_SETFL, O_NONBLOCK);
                l->pipe = dcerpc_server_pipe_create(l->srv, NULL);
        }
        n = recv(l->conn, buf, sizeof(buf), 0);
        if (n == 0 || (n < 0 && errno != EAGAIN)) {
                listener_drop(l);
                return;
        }
        if (n > 0) {
                l->writes++;
                if (l->mode == MODE_SILENT) {
                        return;
                }
                if (l->mode == MODE_NAK) {
                        listener_send(l, nak, sizeof(nak));
                        return;
                }
                if (l->writes > 1 && l->mode == MODE_CLOSE) {
                        listener_drop(l);
                        return;
                }
                if (l->writes > 1 && l->mode == MODE_GARBAGE) {
                        listener_send(l, "HTTP/1.1 400 Bad Request\r\n\r\n",
                                      28);
                        return;
                }
                if (l->writes > 1 && l->mode == MODE_WRONG_CALL) {
                        memset(reply, 0, sizeof(reply));
                        reply[0] = 5;
                        reply[2] = 2;
                        reply[3] = 3;
                        reply[4] = 0x10;
                        reply[8] = 32;
                        reply[12] = 99;
                        reply[16] = 8;
                        listener_send(l, reply, 32);
                        return;
                }
                CHECK(dcerpc_server_pipe_write(l->pipe, buf, n) == 0);
        }
        while (1) {
                if (l->out_pos == l->out_len) {
                        int more;

                        l->out_pos = 0;
                        l->out_len = dcerpc_server_pipe_read(l->pipe, l->out,
                                                             sizeof(l->out),
                                                             &more);
                        if (l->out_len == 0) {
                                return;
                        }
                }
                max = l->mode == MODE_DRIBBLE ? 1 : l->out_len - l->out_pos;
                n = send(l->conn, l->out + l->out_pos, max, MSG_NOSIGNAL);
                if (n < 0) {
                        return;
                }
                l->out_pos += n;
                if (l->mode == MODE_DRIBBLE) {
                        return;
                }
        }
}

/* ------------------------------------------------------- the client */

/* A stub of len bytes, which for a reply is not known before */
struct blob {
        uint32_t len;
        uint8_t *data;
};

static int
blob_coder(char *name _U_, struct dcerpc_context *dce,
           struct dcerpc_pdu *pdu, struct dcerpc_iovec *iov, void *ptr)
{
        struct blob *b = ptr;
        uint32_t i;

        if (dcerpc_uint32_coder("len", dce, pdu, iov, &b->len)) {
                return -1;
        }
        if (b->data == NULL) {
                if (b->len > iov->max_offset) {
                        return -1;
                }
                b->data = dcerpc_alloc_data(pdu, b->len + 1);
        }
        for (i = 0; i < b->len; i++) {
                if (dcerpc_uint8_coder("d", dce, pdu, iov, &b->data[i])) {
                        return -1;
                }
        }
        return 0;
}

#define MAX_CALLS 8
struct result {
        int done;
        int status;
        int order;
        uint32_t len;
        int same;
        struct blob req;
        int destroy;            /* the context, from the callback */
        int call_again;         /* a call from the callback; its result */
};
static int order;

static void
call_cb(struct dcerpc_context *dce, int status, void *data, void *cb_data)
{
        struct result *r = cb_data;
        struct blob *rep = data;

        CHECK(r->done == 0);
        r->done++;
        r->status = status;
        r->order = ++order;
        if (rep) {
                r->len = rep->len;
                r->same = rep->len == r->req.len &&
                        !memcmp(rep->data, r->req.data, rep->len);
                dcerpc_free_data(dce, rep);
        }
        free(r->req.data);
        r->req.data = NULL;
        if (r->call_again) {
                r->call_again = dcerpc_call_async(dce, 0, blob_coder,
                                                  &r->req, blob_coder,
                                                  sizeof(struct blob),
                                                  call_cb, r);
        }
        if (r->destroy) {
                dcerpc_destroy_context(dce);
        }
}

static int
start_call(struct dcerpc_context *dce, struct result *r, uint32_t len)
{
        uint32_t i;
        int rc;

        memset(r, 0, sizeof(*r));
        r->req.len = len;
        r->req.data = malloc(len + 1);
        for (i = 0; i < len; i++) {
                r->req.data[i] = (uint8_t)(i * 31 + len);
        }
        rc = dcerpc_call_async(dce, 0, blob_coder, &r->req, blob_coder,
                               sizeof(struct blob), call_cb, r);
        if (rc) {
                free(r->req.data);
        }
        return rc;
}

/* Run client and servers until r is done; dcerpc_service()'s result */
static int
run(struct dcerpc_context *dce, struct result *r)
{
        time_t end = time(NULL) + 20;
        int rc = 0;

        while (!r->done) {
                struct pollfd pfd;

                listener_run(&echo);
                listener_run(&epm);
                pfd.fd = dcerpc_get_fd(dce);
                pfd.events = (short)dcerpc_which_events(dce);
                pfd.revents = 0;
                poll(&pfd, 1, echo.mode == MODE_DRIBBLE ? 0 : 1);
                rc = dcerpc_service(dce, pfd.revents);
                if (rc < 0 && !r->done) {
                        CHECK(!"service failed without a callback");
                        break;
                }
                if (time(NULL) > end) {
                        CHECK(!"took too long");
                        break;
                }
        }
        return rc;
}

static void
servers_reset(enum mode mode)
{
        listener_drop(&echo);
        listener_drop(&epm);
        echo.mode = mode;
        epm.mode = MODE_SERVE;
        calls_seen = 0;
}

/* A context connecting to port (0: ask the endpoint mapper) */
static struct dcerpc_context *
start(uint16_t port, struct result *r)
{
        struct dcerpc_context *dce = dcerpc_create_context(NULL);

        memset(r, 0, sizeof(*r));
        CHECK(dcerpc_connect_tcp_async(dce, "127.0.0.1", port, &echo_syntax,
                                       call_cb, r) == 0);
        CHECK(r->done == 0);
        return dce;
}

static struct dcerpc_context *
connected(enum mode mode)
{
        struct dcerpc_context *dce;
        struct result r;

        servers_reset(mode);
        dce = start(echo.port, &r);
        run(dce, &r);
        CHECK(r.status == 0);
        return dce;
}

/* -------------------------------------------------------- the tests */

static void
test_calls(enum mode mode)
{
        static const uint32_t lens[MAX_CALLS] = {
                1, 0, 4000, 100000, 17, 5, 300000, 2
        };
        struct dcerpc_context *dce;
        struct result r[MAX_CALLS], c;
        int i, n = mode == MODE_DRIBBLE ? 3 : MAX_CALLS;

        printf("queued calls, mode %d\n", mode);
        dce = dcerpc_create_context(NULL);
        CHECK(dcerpc_get_fd(dce) == -1);
        CHECK(start_call(dce, &r[0], 1) < 0);
        dcerpc_destroy_context(dce);

        servers_reset(mode);
        dce = start(echo.port, &c);
        /* not bound yet, and good for one connection */
        CHECK(start_call(dce, &r[0], 1) == -ENOTCONN);
        CHECK(dcerpc_connect_tcp_async(dce, "127.0.0.1", echo.port,
                                       &echo_syntax, call_cb, &c) == -EINVAL);
        run(dce, &c);
        CHECK(c.status == 0);
        order = 0;
        for (i = 0; i < n; i++) {
                CHECK(start_call(dce, &r[i], lens[i]) == 0);
        }
        run(dce, &r[n - 1]);
        for (i = 0; i < n; i++) {
                CHECK(r[i].done && r[i].status == 0 && r[i].same);
                CHECK(r[i].order == i + 1);
        }
        CHECK(calls_seen == n);
        dcerpc_destroy_context(dce);
}

static void
test_epm(void)
{
        struct dcerpc_context *dce;
        struct result c, r;

        printf("endpoint mapper\n");
        servers_reset(MODE_SERVE);
        mapped_port = echo.port;
        dce = start(0, &c);
        run(dce, &c);
        CHECK(c.status == 0);
        CHECK(start_call(dce, &r, 10) == 0);
        run(dce, &r);
        CHECK(r.status == 0 && r.same);
        dcerpc_destroy_context(dce);

        /* not registered */
        servers_reset(MODE_SERVE);
        mapped_port = 0;
        dce = start(0, &c);
        CHECK(run(dce, &c) == -ENOENT);
        CHECK(c.status == -ENOENT);
        CHECK(strstr(dcerpc_get_error(dce), "no TCP endpoint") != NULL);
        dcerpc_destroy_context(dce);

        /* the port is dead, the endpoint mapper is, it is given up */
        servers_reset(MODE_SERVE);
        mapped_port = 1;
        dce = start(0, &c);
        CHECK(run(dce, &c) == -ECONNREFUSED);
        CHECK(c.status == -ECONNREFUSED);
        dcerpc_destroy_context(dce);

        servers_reset(MODE_SERVE);
        epm.mode = MODE_CLOSE;
        dce = start(0, &c);
        run(dce, &c);
        CHECK(c.status == -ECONNRESET);
        dcerpc_destroy_context(dce);

        servers_reset(MODE_SERVE);
        epm.mode = MODE_NAK;
        dce = start(0, &c);
        c.destroy = 1;
        run(dce, &c);
        CHECK(c.status == -EACCES);

        servers_reset(MODE_SERVE);
        dce = start(0, &c);
        dcerpc_destroy_context(dce);
        CHECK(c.done && c.status == -ECANCELED);
}

static void
test_connect_failures(void)
{
        struct dcerpc_context *dce;
        struct result c;

        printf("failing to connect\n");
        servers_reset(MODE_SERVE);
        dce = start(1, &c);
        CHECK(run(dce, &c) == -ECONNREFUSED);
        CHECK(c.status == -ECONNREFUSED);
        CHECK(dcerpc_service(dce, 0) < 0);
        dcerpc_destroy_context(dce);

        servers_reset(MODE_NAK);
        dce = start(echo.port, &c);
        CHECK(run(dce, &c) < 0);
        CHECK(c.status == -EACCES);
        CHECK(strstr(dcerpc_get_error(dce), "reason 8") != NULL);
        dcerpc_destroy_context(dce);

        servers_reset(MODE_SILENT);
        dce = dcerpc_create_context(NULL);
        CHECK(dcerpc_set_timeout(dce, -1) == -EINVAL);
        CHECK(dcerpc_set_timeout(dce, 1) == 0);
        memset(&c, 0, sizeof(c));
        CHECK(dcerpc_connect_tcp_async(dce, "127.0.0.1", echo.port,
                                       &echo_syntax, call_cb, &c) == 0);
        CHECK(run(dce, &c) == -ETIMEDOUT);
        CHECK(c.status == -ETIMEDOUT);
        dcerpc_destroy_context(dce);
}

/* The first of three calls meets mode; all fail, and so does a fourth */
static void
test_bad_server(enum mode mode, int status)
{
        struct dcerpc_context *dce;
        struct result r[3], late;
        int i;

        printf("bad server, mode %d\n", mode);
        dce = connected(mode);
        for (i = 0; i < 3; i++) {
                CHECK(start_call(dce, &r[i], 5) == 0);
        }
        r[1].call_again = 1;
        run(dce, &r[2]);
        CHECK(r[0].status == status);
        for (i = 0; i < 3; i++) {
                CHECK(r[i].done == 1 && r[i].status < 0);
        }
        CHECK(r[1].call_again == -EIO);
        CHECK(start_call(dce, &late, 5) == -EIO);
        CHECK(dcerpc_get_fd(dce) == -1);
        dcerpc_destroy_context(dce);
}

static void
test_destroy(void)
{
        struct dcerpc_context *dce;
        struct result r[3];
        int i;

        printf("destroying the context\n");
        /* from the callback of the first of three calls */
        dce = connected(MODE_SERVE);
        for (i = 0; i < 3; i++) {
                CHECK(start_call(dce, &r[i], 50000) == 0);
        }
        r[0].destroy = 1;
        CHECK(run(dce, &r[0]) == -ECANCELED);
        CHECK(r[0].status == 0 && r[1].status == -ECANCELED &&
              r[2].status == -ECANCELED);
        /* from the callback of a call that fails with the connection */
        dce = connected(MODE_CLOSE);
        for (i = 0; i < 3; i++) {
                CHECK(start_call(dce, &r[i], 5) == 0);
        }
        r[0].destroy = 1;
        CHECK(run(dce, &r[0]) == -ECANCELED);
        CHECK(r[0].status < 0 && r[1].status == -ECANCELED &&
              r[2].status == -ECANCELED);
        /* with calls queued */
        dce = connected(MODE_SERVE);
        for (i = 0; i < 3; i++) {
                CHECK(start_call(dce, &r[i], 5) == 0);
        }
        dcerpc_destroy_context(dce);
        for (i = 0; i < 3; i++) {
                CHECK(r[i].done == 1 && r[i].status == -ECANCELED);
        }
}

/* dcerpc_connect_tcp() and dcerpc_call(), with the servers in a child */
static void
test_sync(void)
{
        struct dcerpc_context *dce;
        struct blob req, *rep;
        uint8_t data[3] = { 1, 2, 3 };
        pid_t pid;

        printf("synchronous calls\n");
        servers_reset(MODE_SERVE);
        mapped_port = echo.port;
        fflush(stdout);
        pid = fork();
        if (pid == 0) {
                alarm(20);
                while (1) {
                        listener_run(&echo);
                        listener_run(&epm);
                        poll(NULL, 0, 1);
                }
        }
        dce = dcerpc_create_context(NULL);
        CHECK(dcerpc_set_ndr(dce, 2) == 0);
        CHECK(dcerpc_connect_tcp(dce, "127.0.0.1", 0, &echo_syntax) == 0);
        CHECK(dcerpc_get_ndr_flavor(dce) == DCERPC_NDR64);
        req.len = 3;
        req.data = data;
        rep = dcerpc_call(dce, 0, blob_coder, &req, blob_coder,
                          sizeof(*rep));
        CHECK(rep != NULL && rep->len == 3 && !memcmp(rep->data, data, 3));
        dcerpc_free_data(dce, rep);
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
        /* nobody serves the connection now, but the parent has it open */
        dcerpc_destroy_context(dce);

        dce = dcerpc_create_context(NULL);
        CHECK(dcerpc_connect_tcp(dce, "127.0.0.1", 1, &echo_syntax) ==
              -ECONNREFUSED);
        dcerpc_destroy_context(dce);
}

int
main(void)
{
        listener_open(&echo, "echo");
        listener_open(&epm, "epmapper");
        CHECK(dcerpc_server_add_raw_interface(echo.srv, &echo_syntax,
                                              echo_dispatch, NULL,
                                              DCERPC_SERVER_ALL_NDR) == 0);
        CHECK(dcerpc_server_add_interface(epm.srv, &epm_interface, epm_procs,
                                          epm_stubs,
                                          DCERPC_SERVER_ALL_NDR) == 0);
        test_calls(MODE_SERVE);
        test_calls(MODE_DRIBBLE);
        test_epm();
        test_connect_failures();
        test_bad_server(MODE_CLOSE, -ECONNRESET);
        test_bad_server(MODE_GARBAGE, -EPROTO);
        test_bad_server(MODE_WRONG_CALL, -EPROTO);
        test_destroy();
        test_sync();
        listener_drop(&echo);
        listener_drop(&epm);
        dcerpc_server_destroy(echo.srv);
        dcerpc_server_destroy(epm.srv);
        if (failures) {
                printf("%d failures\n", failures);
                return 1;
        }
        return 0;
}
