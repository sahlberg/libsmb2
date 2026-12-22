/* -*-  mode:c; tab-width:8; c-basic-offset:8; indent-tabs-mode:nil;  -*- */
/*
   Copyright (C) 2026 by Ronnie Sahlberg <ronniesahlberg@gmail.com>

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/

/*
 * The ncacn_np transport: a named pipe over SMB2, with libsmb2. np is the
 * pipe.
 *
 * A call that is alone ends in a FSCTL_PIPE_TRANSCEIVE, which also returns
 * the reply, or the start of it with READs for the rest. All servers do that.
 *
 * With several calls in flight all fragments are written, and one READ at a
 * time waits for what the server sends, to whichever call. TRANSCEIVE does
 * not mix with that: Windows fails it with STATUS_PIPE_BUSY if there is
 * another one, or anything to read. That READ can overtake the WRITE, which
 * servers that multiplex do not mind, but ksmbd fails it.
 *
 * A WRITE is sent when the one before it is complete, since the server
 * might take them in another order. How many requests are outstanding is
 * otherwise up to libsmb2.
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dcerpc-private.h"

#ifdef HAVE_LIBSMB2

#include <smb2/smb2.h>
#include <smb2/libsmb2.h>
#include <smb2/libsmb2-raw.h>

#define NP_READ_SIZE 65536

struct dcerpc_np {
        struct dcerpc_context *dce;     /* NULL once closed */
        struct smb2_context *smb2;
        char *path;
        smb2_file_id file_id;
        int opened;
        /* Requests whose callback is still to come. It uses np. */
        int requests;
        int writing;
        int reading;                    /* a READ or TRANSCEIVE */
        struct np_request *out;         /* fragments waiting to be sent */
};

/* An SMB2 request, and the buffer it sends from or reads into */
struct np_request {
        struct np_request *next;
        struct dcerpc_np *np;
        int transceive;
        uint32_t len;
        uint8_t buf[];
};

static void *
np_create(struct dcerpc_context *dce, struct smb2_context *smb2,
                 const char *path)
{
        struct dcerpc_np *np;

        np = calloc(1, sizeof(*np));
        if (np == NULL) {
                return NULL;
        }
        np->dce = dce;
        np->smb2 = smb2;
        np->path = strdup(path);
        if (np->path == NULL) {
                free(np);
                return NULL;
        }
        return np;
}

/* Free np when it is closed and libsmb2 does not know it any more */
static void
np_put(struct dcerpc_np *np)
{
        struct np_request *r;

        if (np->dce != NULL || np->requests) {
                return;
        }
        while ((r = np->out) != NULL) {
                np->out = r->next;
                free(r);
        }
        free(np->path);
        free(np);
}

static void
np_close_cb(struct smb2_context *smb2 _U_, int status _U_,
            void *command_data _U_, void *private_data _U_)
{
        /* best effort; nothing to free */
}

static void
np_close_file(struct dcerpc_np *np)
{
        struct smb2_close_request req;
        struct smb2_pdu *pdu;

        if (!np->opened) {
                return;
        }
        np->opened = 0;
        memset(&req, 0, sizeof(req));
        memcpy(req.file_id, np->file_id, SMB2_FD_SIZE);
        pdu = smb2_cmd_close_async(np->smb2, &req, np_close_cb, NULL);
        if (pdu) {
                smb2_queue_pdu(np->smb2, pdu);
        }
}

static void
np_close(void *transport)
{
        struct dcerpc_np *np = transport;

        np->dce = NULL;
        np_close_file(np);
        np_put(np);
}

/* Tell the RPC layer that an SMB2 request ended badly */
static void
np_failed(struct dcerpc_np *np, const char *what, int status)
{
        int err = nterror_to_errno(status);

        if (np->dce == NULL) {
                return;
        }
        if (status == SMB2_STATUS_SHUTDOWN) {
                /* smb2 is going away, too late for a CLOSE */
                np->opened = 0;
        }
        dcerpc_set_error(np->dce, "DCERPC %s of pipe %s failed (0x%08x) %s",
                         what, np->path, status, nterror_to_str(status));
        dcerpc_transport_failed(np->dce, err ? -err : -EIO);
}

static void
np_open_cb(struct smb2_context *smb2 _U_, int status, void *command_data,
           void *private_data)
{
        struct dcerpc_np *np = private_data;
        struct smb2_create_reply *rep = command_data;

        if (status != SMB2_STATUS_SUCCESS) {
                np_failed(np, "open", status);
        } else {
                memcpy(np->file_id, rep->file_id, SMB2_FD_SIZE);
                np->opened = 1;
                if (np->dce == NULL) {
                        /* closed while opening */
                        np_close_file(np);
                } else {
                        dcerpc_transport_opened(np->dce, 0);
                }
        }
        np->requests--;
        np_put(np);
}

static int
np_open(void *transport)
{
        struct dcerpc_np *np = transport;
        struct smb2_create_request req;
        struct smb2_pdu *pdu;

        memset(&req, 0, sizeof(req));
        req.requested_oplock_level = SMB2_OPLOCK_LEVEL_NONE;
        req.impersonation_level = SMB2_IMPERSONATION_IMPERSONATION;
        req.desired_access = SMB2_FILE_READ_DATA |
                SMB2_FILE_WRITE_DATA |
                SMB2_FILE_APPEND_DATA |
                SMB2_FILE_READ_EA |
                SMB2_FILE_READ_ATTRIBUTES |
                SMB2_FILE_WRITE_EA |
                SMB2_FILE_WRITE_ATTRIBUTES |
                SMB2_READ_CONTROL |
                SMB2_SYNCHRONIZE;
        req.share_access = SMB2_FILE_SHARE_READ |
                SMB2_FILE_SHARE_WRITE |
                SMB2_FILE_SHARE_DELETE;
        req.create_disposition = SMB2_FILE_OPEN;
        req.name = np->path;

        pdu = smb2_cmd_create_async(np->smb2, &req, np_open_cb, np);
        if (pdu == NULL) {
                return -ENOMEM;
        }
        np->requests++;
        smb2_queue_pdu(np->smb2, pdu);
        return 0;
}

static int np_send_next(struct dcerpc_np *np);

static void
np_write_cb(struct smb2_context *smb2 _U_, int status, void *command_data,
            void *private_data)
{
        struct np_request *r = private_data;
        struct dcerpc_np *np = r->np;
        struct smb2_write_reply *rep = command_data;
        int rc;

        np->writing = 0;
        if (status != SMB2_STATUS_SUCCESS) {
                np_failed(np, "fragment WRITE", status);
        } else if (np->dce != NULL &&
                   (rep == NULL || rep->count != r->len)) {
                dcerpc_set_error(np->dce, "Incomplete DCERPC fragment WRITE");
                dcerpc_transport_failed(np->dce, -EIO);
        } else if (np->dce != NULL) {
                rc = np_send_next(np);
                if (rc && np->dce != NULL) {
                        dcerpc_transport_failed(np->dce, rc);
                }
        }
        free(r);
        np->requests--;
        np_put(np);
}

/*
 * Free the output of a PIPE_TRANSCEIVE reply. libsmb2 decodes every reply
 * whose status is not of error severity (warnings such as BUFFER_OVERFLOW,
 * informational ones) as an ioctl reply with an allocated output, whatever
 * its status; an error reply is a struct smb2_error_reply instead and has
 * no output of ours.
 */
static void
np_free_output(struct smb2_context *smb2, uint32_t status,
               struct smb2_ioctl_reply *rep)
{
        if (rep == NULL || status == SMB2_STATUS_STOPPED_ON_SYMLINK) {
                return;
        }
        if ((status & SMB2_STATUS_SEVERITY_MASK) ==
            SMB2_STATUS_SEVERITY_ERROR &&
            status != SMB2_STATUS_MORE_PROCESSING_REQUIRED) {
                return;
        }
        smb2_free_data(smb2, rep->output);
        rep->output = NULL;
}

static void
np_transceive_cb(struct smb2_context *smb2, int status, void *command_data,
                 void *private_data)
{
        struct np_request *r = private_data;
        struct dcerpc_np *np = r->np;
        struct smb2_ioctl_reply *rep = command_data;

        np->reading = 0;
        /* BUFFER_OVERFLOW: the rest is still to be read from the pipe */
        if (status != SMB2_STATUS_SUCCESS &&
            status != (int)SMB2_STATUS_BUFFER_OVERFLOW) {
                np_failed(np, "PIPE_TRANSCEIVE", status);
        } else if (np->dce == NULL) {
                /* closed */
        } else if (rep == NULL || rep->output == NULL ||
                   rep->output_count == 0) {
                dcerpc_set_error(np->dce, "DCERPC PIPE_TRANSCEIVE returned "
                                 "nothing");
                dcerpc_transport_failed(np->dce, -EIO);
        } else {
                dcerpc_transport_received(np->dce, rep->output,
                                          rep->output_count);
        }
        np_free_output(smb2, status, rep);
        free(r);
        np->requests--;
        np_put(np);
}

/* Send the next fragment, unless one is on its way already */
static int
np_send_next(struct dcerpc_np *np)
{
        struct np_request *r = np->out;
        struct smb2_pdu *pdu;

        if (r == NULL || np->writing) {
                return 0;
        }
        if (r->transceive) {
                struct smb2_ioctl_request req;

                memset(&req, 0, sizeof(req));
                req.ctl_code = SMB2_FSCTL_PIPE_TRANSCEIVE;
                memcpy(req.file_id, np->file_id, SMB2_FD_SIZE);
                req.input_count = r->len;
                req.input = r->buf;
                req.flags = SMB2_0_IOCTL_IS_FSCTL;
                pdu = smb2_cmd_ioctl_async(np->smb2, &req,
                                           np_transceive_cb, r);
        } else {
                struct smb2_write_request req;

                memset(&req, 0, sizeof(req));
                memcpy(req.file_id, np->file_id, SMB2_FD_SIZE);
                req.length = r->len;
                req.buf = r->buf;
                pdu = smb2_cmd_write_async(np->smb2, &req, 0, np_write_cb, r);
        }
        if (pdu == NULL) {
                dcerpc_set_error(np->dce, "Failed to create an SMB2 request "
                                 "for pipe %s", np->path);
                return -ENOMEM;
        }
        np->out = r->next;
        np->writing = !r->transceive;
        np->requests++;
        smb2_queue_pdu(np->smb2, pdu);
        return 0;
}

static int
np_send(void *transport, const uint8_t *buf, size_t len, int flags)
{
        struct dcerpc_np *np = transport;
        struct np_request *r, **pp;

        r = malloc(sizeof(*r) + len);
        if (r == NULL) {
                return -ENOMEM;
        }
        r->next = NULL;
        r->np = np;
        r->len = (uint32_t)len;
        r->transceive = flags & DCERPC_SEND_ALONE;
        if (r->transceive) {
                /* from now on, while it waits for the WRITEs too */
                np->reading = 1;
        }
        memcpy(r->buf, buf, len);
        for (pp = &np->out; *pp; pp = &(*pp)->next) {
        }
        *pp = r;
        return np_send_next(np);
}

static void
np_read_cb(struct smb2_context *smb2 _U_, int status, void *command_data,
           void *private_data)
{
        struct np_request *r = private_data;
        struct dcerpc_np *np = r->np;
        struct smb2_read_reply *rep = command_data;

        np->reading = 0;
        /* BUFFER_OVERFLOW: a fragment larger than the buffer */
        if (status != SMB2_STATUS_SUCCESS &&
            status != (int)SMB2_STATUS_BUFFER_OVERFLOW) {
                np_failed(np, "READ", status);
        } else if (np->dce == NULL) {
                /* closed */
        } else if (rep == NULL || rep->data_length == 0 ||
                   rep->data_length > r->len) {
                dcerpc_set_error(np->dce, "DCERPC READ returned %u bytes",
                                 rep ? rep->data_length : 0);
                dcerpc_transport_failed(np->dce, -EIO);
        } else {
                dcerpc_transport_received(np->dce, r->buf, rep->data_length);
        }
        free(r);
        np->requests--;
        np_put(np);
}

static int
np_recv_more(void *transport)
{
        struct dcerpc_np *np = transport;
        struct smb2_read_request req;
        struct np_request *r;
        struct smb2_pdu *pdu;

        if (np->reading) {
                return 0;
        }
        r = malloc(sizeof(*r) + NP_READ_SIZE);
        if (r == NULL) {
                return -ENOMEM;
        }
        r->np = np;
        r->len = NP_READ_SIZE;

        memset(&req, 0, sizeof(req));
        req.length = r->len;
        req.buf = r->buf;
        memcpy(req.file_id, np->file_id, SMB2_FD_SIZE);
        req.channel = SMB2_CHANNEL_NONE;
        pdu = smb2_cmd_read_async(np->smb2, &req, np_read_cb, r);
        if (pdu == NULL) {
                free(r);
                return -ENOMEM;
        }
        np->reading = 1;
        np->requests++;
        smb2_queue_pdu(np->smb2, pdu);
        return 0;
}

static int
np_get_fd(void *transport)
{
        return smb2_get_fd(((struct dcerpc_np *)transport)->smb2);
}

static int
np_which_events(void *transport)
{
        return smb2_which_events(((struct dcerpc_np *)transport)->smb2);
}

static int
np_service(void *transport, int revents)
{
        return smb2_service(((struct dcerpc_np *)transport)->smb2, revents);
}

static const struct dcerpc_transport_ops np_ops = {
        .open = np_open,
        .send = np_send,
        .recv_more = np_recv_more,
        .close = np_close,
        .get_fd = np_get_fd,
        .which_events = np_which_events,
        .service = np_service,
};

/*
 * Convenience constructor: create an smb2 context from an SMB URL, apply
 * user/domain and query args from the URL, connect IPC$, and wrap it in a
 * dcerpc context that owns the smb2 lifecycle.
 *
 * URL format (same as smb2_parse_url):
 *   smb://[[domain;]user@]server[:port]/[share[/path]][?args]
 *
 * Query args are applied by smb2_parse_url (e.g. ?sign, ?seal, ?sec=ntlmssp).
 * Signing is not forced here; pass ?sign when the client wants it.
 *
 * The share path is ignored for tree connect; DCE/RPC named pipes always
 * use IPC$. Call dcerpc_connect_context() afterwards to open the pipe.
 *
 * On success the returned context owns smb2; dcerpc_destroy_context() will
 * disconnect IPC$ and destroy the smb2 context. On failure returns NULL.
 */
struct dcerpc_context *
dcerpc_create_context_smb(const char *smb_url)
{
        struct smb2_context *smb2;
        struct smb2_url *url;
        struct dcerpc_context *dce;

        if (smb_url == NULL) {
                return NULL;
        }

        smb2 = smb2_init_context();
        if (smb2 == NULL) {
                return NULL;
        }

        url = smb2_parse_url(smb2, smb_url);
        if (url == NULL) {
                smb2_destroy_context(smb2);
                return NULL;
        }

        if (url->user) {
                smb2_set_user(smb2, url->user);
        }
        if (url->domain) {
                smb2_set_domain(smb2, url->domain);
        }

        if (smb2_connect_share(smb2, url->server, "IPC$", NULL) < 0) {
                smb2_destroy_url(url);
                smb2_destroy_context(smb2);
                return NULL;
        }
        smb2_destroy_url(url);

        dce = dcerpc_create_context(smb2);
        if (dce == NULL) {
                smb2_disconnect_share(smb2);
                smb2_destroy_context(smb2);
                return NULL;
        }

        dce->owns_smb2 = 1;
        return dce;
}

/* dce, which owned smb2, is gone */
void
dcerpc_smb2_disconnect(struct smb2_context *smb2)
{
        smb2_disconnect_share(smb2);
        smb2_destroy_context(smb2);
}

int
dcerpc_connect_context_async(struct dcerpc_context *dce, const char *path,
                             p_syntax_id_t *syntax,
                             dcerpc_cb cb, void *cb_data)
{
        char *copy;

        if (dcerpc_need_smb2(dce)) {
                return -EINVAL;
        }
        copy = strdup(path);
        if (copy == NULL) {
                dcerpc_set_error(dce, "Failed to allocate path for "
                                 "dcercp context.");
                return -ENOMEM;
        }
        free(dce->path);
        dce->path = copy;
        dce->syntax = syntax;
        return dcerpc_open_async(dce, cb, cb_data);
}

/* Open the pipe dcerpc_connect_context_async() named, and bind */
int
dcerpc_open_async(struct dcerpc_context *dce, dcerpc_cb cb, void *cb_data)
{
        void *np;

        if (dcerpc_need_smb2(dce)) {
                return -EINVAL;
        }
        if (dce->destroying) {
                return -ECANCELED;
        }
        if (dce->connecting != NULL || dce->calls != NULL) {
                dcerpc_set_error(dce, "The dcerpc context is in use");
                return -EBUSY;
        }
        if (dce->path == NULL) {
                dcerpc_set_error(dce, "The dcerpc context has no pipe");
                return -EINVAL;
        }
        np = np_create(dce, dce->smb2, dce->path);
        if (np == NULL) {
                dcerpc_set_error(dce, "Failed to allocate the pipe");
                return -ENOMEM;
        }
        dcerpc_close_transport(dce);
        dce->ndr = smb2_get_ndr(dce->smb2);
        dce->packed_drep[0] = DCERPC_DR_ASCII;
        if (!smb2_get_endianness(dce->smb2)) {
                dce->packed_drep[0] |= DCERPC_DR_LITTLE_ENDIAN;
        }
        return dcerpc_connect(dce, &np_ops, np, cb, cb_data);
}

/*
 * Synchronous open+bind of a DCE/RPC named pipe (wraps
 * dcerpc_connect_context_async + event wait).
 *
 * Returns 0 on success. On failure returns non-zero; check
 * dcerpc_get_error() / smb2_get_error().
 */
int
dcerpc_connect_context(struct dcerpc_context *dce, const char *path,
                       p_syntax_id_t *syntax)
{
        struct dcerpc_sync_cb_data *scb;

        if (dce == NULL) {
                return -1;
        }
        if (dcerpc_need_smb2(dce)) {
                return -EINVAL;
        }
        scb = dcerpc_sync_create(dce);
        if (scb == NULL) {
                return -ENOMEM;
        }
        return dcerpc_sync_connect(dce, scb,
                                   dcerpc_connect_context_async(
                                           dce, path, syntax,
                                           dcerpc_call_sync_cb, scb));
}

#else /* !HAVE_LIBSMB2 */

struct dcerpc_context *
dcerpc_create_context_smb(const char *smb_url _U_)
{
        return NULL;
}

void
dcerpc_smb2_disconnect(struct smb2_context *smb2 _U_)
{
}

int
dcerpc_connect_context(struct dcerpc_context *dce, const char *path _U_,
                       p_syntax_id_t *syntax _U_)
{
        return dcerpc_need_smb2(dce);
}

int
dcerpc_connect_context_async(struct dcerpc_context *dce,
                             const char *path _U_,
                             p_syntax_id_t *syntax _U_,
                             dcerpc_cb cb _U_, void *cb_data _U_)
{
        return dcerpc_need_smb2(dce);
}

int
dcerpc_open_async(struct dcerpc_context *dce, dcerpc_cb cb _U_,
                  void *cb_data _U_)
{
        return dcerpc_need_smb2(dce);
}

#endif /* HAVE_LIBSMB2 */
