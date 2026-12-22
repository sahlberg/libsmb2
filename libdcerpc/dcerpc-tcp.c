/* -*-  mode:c; tab-width:8; c-basic-offset:8; indent-tabs-mode:nil;  -*- */
/*
   Copyright (C) 2026 by Ronnie Sahlberg <ronniesahlberg@gmail.com>

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/

/*
 * The ncacn_ip_tcp transport: a non-blocking socket, and a queue of bytes
 * to send. Without a port, connecting starts with asking the endpoint
 * mapper, over a connection of its own.
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#ifdef HAVE_DCERPC_TCP

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <dcerpc/dcerpc.h>
#include <dcerpc/epm.h>
#include "dcerpc-private.h"

struct dcerpc_tcp {
        struct dcerpc_context *dce;     /* NULL once closed */
        int busy;                       /* closing waits for this to be 0 */
        char *host;
        uint16_t port;          /* 0 while it is not known */
        struct dcerpc_context *epm;     /* to ask for it */

        int fd;
        int connected;
        struct addrinfo *addrs;
        struct addrinfo *next;  /* to try if this one fails */

        uint8_t *out;
        size_t out_len;
        size_t out_pos;
        size_t out_cap;
};

/* Start connecting to the next address. 0, or -errno once none is left. */
static int
tcp_try_next(struct dcerpc_tcp *tcp, int err)
{
        while (tcp->next != NULL) {
                struct addrinfo *ai = tcp->next;
                int one = 1;
                int flags;

                tcp->next = ai->ai_next;
                if (tcp->fd != -1) {
                        close(tcp->fd);
                }
                tcp->fd = socket(ai->ai_family, SOCK_STREAM, ai->ai_protocol);
                if (tcp->fd == -1) {
                        err = -errno;
                        continue;
                }
                flags = fcntl(tcp->fd, F_GETFL, 0);
                if (flags == -1 ||
                    fcntl(tcp->fd, F_SETFL, flags | O_NONBLOCK) == -1 ||
                    fcntl(tcp->fd, F_SETFD, FD_CLOEXEC) == -1) {
                        err = -errno;
                        continue;
                }
                setsockopt(tcp->fd, IPPROTO_TCP, TCP_NODELAY, &one,
                           sizeof(one));
                if (connect(tcp->fd, ai->ai_addr, ai->ai_addrlen) == 0 ||
                    errno == EINPROGRESS) {
                        /* either way POLLOUT tells how it went */
                        return 0;
                }
                err = -errno;
        }
        return err;
}

static void
tcp_free(struct dcerpc_tcp *tcp)
{
        if (tcp->fd != -1) {
                close(tcp->fd);
        }
        if (tcp->addrs) {
                freeaddrinfo(tcp->addrs);
        }
        free(tcp->host);
        free(tcp->out);
        free(tcp);
}

static void *
tcp_create(struct dcerpc_context *dce, const char *host, uint16_t port)
{
        struct dcerpc_tcp *tcp;

        tcp = calloc(1, sizeof(*tcp));
        if (tcp == NULL) {
                return NULL;
        }
        tcp->dce = dce;
        tcp->port = port;
        tcp->fd = -1;
        tcp->host = strdup(host);
        if (tcp->host == NULL) {
                tcp_free(tcp);
                return NULL;
        }
        return tcp;
}

/* Connect to tcp->port */
static int
tcp_connect(struct dcerpc_tcp *tcp)
{
        struct addrinfo hints;
        char service[8];
        int rc;

        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        snprintf(service, sizeof(service), "%u", tcp->port);
        rc = getaddrinfo(tcp->host, service, &hints, &tcp->addrs);
        if (rc) {
                tcp->addrs = NULL;
                dcerpc_set_error(tcp->dce, "Failed to resolve %s: %s",
                                 tcp->host, gai_strerror(rc));
                return -EHOSTUNREACH;
        }
        tcp->next = tcp->addrs;
        rc = tcp_try_next(tcp, -EHOSTUNREACH);
        if (rc) {
                dcerpc_set_error(tcp->dce, "Failed to connect to %s port "
                                 "%u: %s", tcp->host, tcp->port,
                                 strerror(-rc));
        }
        return rc;
}

/* Where endpoint mappers listen. They do not have an entry for this. */
#define EPM_TCP_PORT 135

/* A question to the endpoint mapper: which port serves an interface */
struct tcp_epm_query {
        struct dcerpc_tcp *tcp;         /* who wants to know */
        struct epm_Map_req req;
        struct epm_twr_t tower;
        uint8_t octets[DCERPC_EPM_TCP_TOWER_LEN];
};

/*
 * The endpoint mapper has answered, or failed. This is called from a
 * callback of tcp->epm, so within tcp_service() or tcp_close().
 */
static void
tcp_epm_done(struct tcp_epm_query *q, int status, uint16_t port)
{
        struct dcerpc_tcp *tcp = q->tcp;
        struct dcerpc_context *epm = tcp->epm;

        free(q);
        if (tcp->dce == NULL) {
                /* tcp_close() */
                return;
        }
        if (status) {
                dcerpc_set_error(tcp->dce, "Endpoint mapper of %s: %s",
                                 tcp->host, dcerpc_get_error(epm));
        }
        tcp->epm = NULL;
        dcerpc_destroy_context(epm);
        if (status == 0) {
                tcp->port = port;
                status = tcp_connect(tcp);
        }
        if (status) {
                dcerpc_transport_failed(tcp->dce, status);
        } else {
                dcerpc_start_timer(tcp->dce);
        }
}

static void
tcp_epm_map_cb(struct dcerpc_context *epm, int status,
               void *command_data, void *cb_data)
{
        struct tcp_epm_query *q = cb_data;
        struct epm_Map_rep *rep = command_data;
        uint16_t port = 0;
        uint32_t i;

        if (status == 0) {
                for (i = 0; rep->status == EPM_STATUS_OK && port == 0 &&
                             i < rep->NumTowers; i++) {
                        /* The address in it is not used: we have one */
                        if (rep->Towers[i] == NULL ||
                            dcerpc_epm_tower_get_ncacn_ip_tcp(rep->Towers[i],
                                                              NULL, &port)) {
                                port = 0;
                        }
                }
                if (port == 0) {
                        dcerpc_set_error(epm, "the interface has no TCP "
                                         "endpoint (status 0x%08x)",
                                         rep->status);
                        status = -ENOENT;
                }
                dcerpc_free_data(epm, rep);
        }
        tcp_epm_done(q, status, port);
}

static void
tcp_epm_bound_cb(struct dcerpc_context *epm, int status,
                 void *command_data _U_, void *cb_data)
{
        struct tcp_epm_query *q = cb_data;

        if (status == 0) {
                status = dcerpc_call_async(epm, EPM_MAP, epm_Map_req_coder,
                                           &q->req, epm_Map_rep_coder,
                                           sizeof(struct epm_Map_rep),
                                           tcp_epm_map_cb, q);
                if (status == 0) {
                        return;
                }
        }
        tcp_epm_done(q, status, 0);
}

static int
tcp_epm_start(struct dcerpc_tcp *tcp)
{
        struct tcp_epm_query *q;
        int rc;

        q = calloc(1, sizeof(*q));
        tcp->epm = dcerpc_create_context(NULL);
        if (q == NULL || tcp->epm == NULL) {
                rc = -ENOMEM;
                goto fail;
        }
        q->tcp = tcp;
        dcerpc_epm_tcp_tower(tcp->dce->syntax, q->octets);
        q->tower.TowerLength = sizeof(q->octets);
        q->tower.TowerOctetString = q->octets;
        q->req.MapTower = &q->tower;
        q->req.MaxTowers = 4;
        tcp->epm->timeout = tcp->dce->timeout;
        rc = dcerpc_connect_tcp_async(tcp->epm, tcp->host, EPM_TCP_PORT,
                                      &epm_interface, tcp_epm_bound_cb, q);
        if (rc == 0) {
                return 0;
        }
        dcerpc_set_error(tcp->dce, "Endpoint mapper of %s: %s", tcp->host,
                         dcerpc_get_error(tcp->epm));
 fail:
        dcerpc_destroy_context(tcp->epm);
        tcp->epm = NULL;
        free(q);
        return rc;
}

static int
tcp_open(void *transport)
{
        struct dcerpc_tcp *tcp = transport;

        return tcp->port ? tcp_connect(tcp) : tcp_epm_start(tcp);
}

static void
tcp_close(void *transport)
{
        struct dcerpc_tcp *tcp = transport;

        tcp->dce = NULL;
        /* its callback comes now, and finds tcp->dce gone */
        dcerpc_destroy_context(tcp->epm);
        tcp->epm = NULL;
        if (tcp->busy == 0) {
                tcp_free(tcp);
        }
}

static int
tcp_get_fd(void *transport)
{
        struct dcerpc_tcp *tcp = transport;

        return tcp->epm != NULL ? dcerpc_get_fd(tcp->epm) : tcp->fd;
}

static int
tcp_which_events(void *transport)
{
        struct dcerpc_tcp *tcp = transport;

        if (tcp->epm != NULL) {
                return dcerpc_which_events(tcp->epm);
        }
        if (!tcp->connected) {
                return POLLOUT;
        }
        return POLLIN | (tcp->out_pos < tcp->out_len ? POLLOUT : 0);
}

static int
tcp_send(void *transport, const uint8_t *buf, size_t len, int flags _U_)
{
        struct dcerpc_tcp *tcp = transport;

        if (tcp->out_pos == tcp->out_len) {
                tcp->out_pos = tcp->out_len = 0;
        }
        if (tcp->out_cap - tcp->out_len < len) {
                size_t left = tcp->out_len - tcp->out_pos;
                size_t cap = 2 * (left + len);
                uint8_t *n = malloc(cap);

                if (n == NULL) {
                        return -ENOMEM;
                }
                if (left) {
                        memcpy(n, tcp->out + tcp->out_pos, left);
                }
                free(tcp->out);
                tcp->out = n;
                tcp->out_cap = cap;
                tcp->out_len = left;
                tcp->out_pos = 0;
        }
        memcpy(tcp->out + tcp->out_len, buf, len);
        tcp->out_len += len;
        return 0;
}

/* The socket is always read */
static int
tcp_recv_more(void *transport _U_)
{
        return 0;
}

/* Finish connecting. 1 if that is done now, 0 if not yet, or -errno. */
static int
tcp_finish_connect(struct dcerpc_tcp *tcp, int revents)
{
        socklen_t len = sizeof(int);
        int err = 0;

        if (!(revents & (POLLOUT | POLLERR | POLLHUP))) {
                return 0;
        }
        if (getsockopt(tcp->fd, SOL_SOCKET, SO_ERROR, &err, &len)) {
                err = errno;
        }
        if (err) {
                return tcp_try_next(tcp, -err);
        }
        tcp->connected = 1;
        return 1;
}

static int
tcp_flush(struct dcerpc_tcp *tcp)
{
        while (tcp->out_pos < tcp->out_len) {
                ssize_t n = send(tcp->fd, tcp->out + tcp->out_pos,
                                 tcp->out_len - tcp->out_pos, MSG_NOSIGNAL);

                if (n >= 0) {
                        tcp->out_pos += (size_t)n;
                } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        break;
                } else if (errno != EINTR) {
                        return -errno;
                }
        }
        return 0;
}

/* Reads per service, so a busy server can not hog the event loop */
#define TCP_MAX_READS 16

static int
tcp_do_service(struct dcerpc_tcp *tcp, int revents)
{
        uint8_t buf[16384];
        int i, rc;

        if (tcp->epm != NULL) {
                /* It reports through its callbacks, and has the timeout */
                dcerpc_service(tcp->epm, revents);
                if (tcp->epm != NULL) {
                        tcp->dce->deadline = tcp->epm->deadline;
                }
                return 0;
        }
        if (!tcp->connected) {
                rc = tcp_finish_connect(tcp, revents);
                if (rc <= 0) {
                        return rc;
                }
                dcerpc_transport_opened(tcp->dce, 0);
        }
        /* Any upcall can end in tcp_close() */
        for (i = 0; tcp->dce != NULL && i < TCP_MAX_READS; i++) {
                ssize_t n = recv(tcp->fd, buf, sizeof(buf), 0);

                if (n > 0) {
                        dcerpc_transport_received(tcp->dce, buf, (size_t)n);
                } else if (n == 0) {
                        return -ECONNRESET;
                } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        break;
                } else if (errno != EINTR) {
                        return -errno;
                }
        }
        return tcp->dce != NULL ? tcp_flush(tcp) : 0;
}

static int
tcp_service(void *transport, int revents)
{
        struct dcerpc_tcp *tcp = transport;
        int rc;

        tcp->busy++;
        rc = tcp_do_service(tcp, revents);
        if (rc && tcp->dce != NULL) {
                dcerpc_set_error(tcp->dce, "Connection to %s port %u failed: "
                                 "%s", tcp->host, tcp->port, strerror(-rc));
                dcerpc_transport_failed(tcp->dce, rc);
        }
        if (--tcp->busy == 0 && tcp->dce == NULL) {
                tcp_free(tcp);
        }
        return rc;
}

static const struct dcerpc_transport_ops tcp_ops = {
        .open = tcp_open,
        .send = tcp_send,
        .recv_more = tcp_recv_more,
        .close = tcp_close,
        .get_fd = tcp_get_fd,
        .which_events = tcp_which_events,
        .service = tcp_service,
};

int
dcerpc_connect_tcp_async(struct dcerpc_context *dce, const char *server,
                         uint16_t port, p_syntax_id_t *syntax,
                         dcerpc_cb cb, void *cb_data)
{
        void *tcp;
        int rc;

        if (dce == NULL || server == NULL || syntax == NULL || cb == NULL) {
                return -EINVAL;
        }
        if (dce->smb2 != NULL || dce->server != NULL || dce->destroying) {
                dcerpc_set_error(dce, "Connecting over TCP takes a new "
                                 "dcerpc context, without an smb2 context");
                return -EINVAL;
        }
        if (port == 0 && !memcmp(&syntax->uuid, &epm_interface.uuid,
                                 sizeof(syntax->uuid))) {
                port = EPM_TCP_PORT;
        }
        dce->server = strdup(server);
        tcp = tcp_create(dce, server, port);
        if (dce->server != NULL && tcp != NULL) {
                dce->syntax = syntax;
                dce->packed_drep[0] = DCERPC_DR_ASCII |
                        DCERPC_DR_LITTLE_ENDIAN;
                rc = dcerpc_connect(dce, &tcp_ops, tcp, cb, cb_data);
        } else {
                if (tcp != NULL) {
                        tcp_close(tcp);
                }
                rc = -ENOMEM;
        }
        if (rc) {
                /* It can be tried again */
                free(dce->server);
                dce->server = NULL;
        }
        return rc;
}

int
dcerpc_connect_tcp(struct dcerpc_context *dce, const char *server,
                   uint16_t port, p_syntax_id_t *syntax)
{
        struct dcerpc_sync_cb_data *scb;

        if (dce == NULL) {
                return -EINVAL;
        }
        scb = dcerpc_sync_create(dce);
        if (scb == NULL) {
                return -ENOMEM;
        }
        return dcerpc_sync_connect(dce, scb,
                                   dcerpc_connect_tcp_async(
                                           dce, server, port, syntax,
                                           dcerpc_call_sync_cb, scb));
}

#else /* !HAVE_DCERPC_TCP */

#include <errno.h>
#include "dcerpc-private.h"

int
dcerpc_connect_tcp_async(struct dcerpc_context *dce,
                         const char *server _U_, uint16_t port _U_,
                         p_syntax_id_t *syntax _U_, dcerpc_cb cb _U_,
                         void *cb_data _U_)
{
        dcerpc_set_error(dce, "libdcerpc was built without TCP");
        return -ENOTSUP;
}

int
dcerpc_connect_tcp(struct dcerpc_context *dce, const char *server _U_,
                   uint16_t port _U_, p_syntax_id_t *syntax _U_)
{
        dcerpc_set_error(dce, "libdcerpc was built without TCP");
        return -ENOTSUP;
}

#endif /* HAVE_DCERPC_TCP */
