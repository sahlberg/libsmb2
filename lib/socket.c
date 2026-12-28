/* -*-  mode:c; tab-width:8; c-basic-offset:8; indent-tabs-mode:nil;  -*- */
/*
   Copyright (C) 2016 by Ronnie Sahlberg <ronniesahlberg@gmail.com>

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU Lesser General Public License as published by
   the Free Software Foundation; either version 2.1 of the License, or
   (at your option) any later version.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU Lesser General Public License for more details.

   You should have received a copy of the GNU Lesser General Public License
   along with this program; if not, see <http://www.gnu.org/licenses/>.
*/
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#ifdef HAVE_ARPA_INET_H
#include <arpa/inet.h>
#endif

#ifdef HAVE_NETDB_H
#include <netdb.h>
#endif

#ifdef HAVE_NETINET_TCP_H
#include <netinet/tcp.h>
#endif

#ifdef HAVE_NETINET_IN_H
#include <netinet/in.h>
#endif

#ifdef HAVE_SYS_POLL_H
#include <sys/poll.h>
#endif

#ifdef HAVE_POLL_H
#include <poll.h>
#endif

#ifdef HAVE_STDLIB_H
#include <stdlib.h>
#endif

#ifdef HAVE_STDIO_H
#include <stdio.h>
#endif

#ifdef HAVE_STRING_H
#include <string.h>
#endif

/* On libogc/libogc2 FIONBIO must come from <network.h>, which only defines it
 * if nobody did before. The toolchain's <sys/ioctl.h> defines a different
 * value that net_ioctl() rejects with EINVAL, so don't include it there. */
#if defined(HAVE_SYS_IOCTL_H) && !defined(__wii__) && !defined(__gamecube__)
#include <sys/ioctl.h>
#endif

#ifdef HAVE_SYS_TYPES_H
#include <sys/types.h>
#endif

#ifdef HAVE_SYS_UIO_H
#include <sys/uio.h>
#endif

#ifdef HAVE_SYS__IOVEC_H
#include <sys/_iovec.h>
#endif

#ifdef HAVE_TIME_H
#include <time.h>
#endif

#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif

#ifdef HAVE_SYS_UNISTD_H
#include <sys/unistd.h>
#endif

#ifdef HAVE_STDINT_H
#include <stdint.h>
#endif

#ifdef HAVE_FCNTL_H
#include <fcntl.h>
#endif

#ifdef HAVE_SYS_FCNTL_H
#include <sys/fcntl.h>
#endif

#ifdef HAVE_SYS_SOCKET_H
#include <sys/socket.h>
#endif

#include <errno.h>

#include "compat.h"

#if defined(__PS2__) && defined(_EE)
#include <ps2sdkapi.h>
#endif

#include "slist.h"
#include "smb2.h"
#include "libsmb2.h"
#include "smb3-seal.h"
#include "libsmb2-private.h"
#include "portable-endian.h"
#include <errno.h>

#define MAX_URL_SIZE 1024

/* Timeout in ms between 2 consecutive socket connection.
 * The rfc8305 recommends a timeout of 250ms and a minimum timeout of 100ms.
 * Since the smb is most likely used on local network, use an aggressive
 * timeout of 100ms. */
#define HAPPY_EYEBALLS_TIMEOUT 100
#if !defined(HAVE_LINGER) && !defined(_WIN32)
struct linger
{
        int     l_onoff;    /* Linger active        */
        int     l_linger;   /* How long to linger for   */
};
#endif
static int
smb2_connect_async_next_addr(struct smb2_context *smb2, const struct addrinfo *base);

void
smb2_close_connecting_fds(struct smb2_context *smb2)
{
        size_t i;
        for (i = 0; i < smb2->connecting_fds_count; ++i) {
                t_socket fd = smb2->connecting_fds[i];

                /* Don't close the connected fd */
                if (fd == smb2->fd || !SMB2_VALID_SOCKET(fd))
                        continue;

                if (smb2->change_fd) {
                        smb2->change_fd(smb2, fd, SMB2_DEL_FD);
                }
                close(fd);
        }
        free(smb2->connecting_fds);
        smb2->connecting_fds = NULL;
        smb2->connecting_fds_count = 0;

        if (smb2->addrinfos != NULL) {
                freeaddrinfo(smb2->addrinfos);
                smb2->addrinfos = NULL;
        }
        smb2->next_addrinfo = NULL;
}

static int
smb2_get_real_credit_charge_for_one_pdu(struct smb2_context *smb2, struct smb2_header *hdr)
{
        int credits;

        credits = hdr->credit_charge;
        if (hdr->command == SMB2_NEGOTIATE) {
                /* Mirror the special case in smb2_allocate_pdu. */
        } else if (smb2->dialect <= SMB2_VERSION_0202) {
                ++ credits;
        }

        return credits;
}

static int
smb2_get_credit_charge(struct smb2_context *smb2, struct smb2_pdu *pdu)
{
        int credits = 0;

        while (pdu) {
                credits += smb2_get_real_credit_charge_for_one_pdu(smb2, &pdu->header);
                pdu = pdu->next_compound;
        }

        return credits;
}

int
smb2_which_events(struct smb2_context *smb2)
{
        int events = SMB2_VALID_SOCKET(smb2->fd) ? POLLIN : POLLOUT;

#ifdef HAVE_LIBQUIC
        if (smb2->quic_hs != NULL) {
                return smb2_quic_events(smb2);
        }
#endif
#ifdef HAVE_LIBRDMACM
        /* The epoll fd never polls writable. Output is flushed when we
         * queue it and whenever completions are serviced. */
        if (smb2->rdma && SMB2_VALID_SOCKET(smb2->fd)) {
                return POLLIN;
        }
#endif

        if (smb2->send_broken ||
            (smb2->outqueue != NULL &&
             smb2_get_credit_charge(smb2, smb2->outqueue) <= smb2->credits)) {
                events |= POLLOUT;
        }

        return events;
}

t_socket smb2_get_fd(struct smb2_context *smb2)
{
        if (SMB2_VALID_SOCKET(smb2->fd)) {
                return smb2->fd;
        } else if (smb2->connecting_fds_count > 0) {
                return smb2->connecting_fds[0];
        } else {
                return -1;
        }
}

const t_socket *
smb2_get_fds(struct smb2_context *smb2, size_t *fd_count, int *timeout)
{
        if (SMB2_VALID_SOCKET(smb2->fd)) {
                *fd_count = 1;
                *timeout = -1;
                return &smb2->fd;
        } else {
                *fd_count = smb2->connecting_fds_count;
                *timeout = smb2->next_addrinfo != NULL ? HAPPY_EYEBALLS_TIMEOUT : -1;
                return smb2->connecting_fds;
        }
}

/* A QUIC socket reports the peer closing as ENOTCONN or EPIPE where TCP
 * returns 0 from a read. */
static int
smb2_peer_closed(int err)
{
#ifdef EPIPE
        if (err == EPIPE) {
                return 1;
        }
#endif
#ifdef ENOTCONN
        if (err == ENOTCONN) {
                return 1;
        }
#endif
#ifdef ECONNRESET
        if (err == ECONNRESET) {
                return 1;
        }
#endif
#ifdef WSAENOTCONN
        if (err == WSAENOTCONN) {
                return 1;
        }
#endif
#ifdef WSAECONNRESET
        if (err == WSAECONNRESET) {
                return 1;
        }
#endif
        return 0;
}

/* writev(), without the SIGPIPE when the server has closed the connection */
static ssize_t
smb2_socket_writev(t_socket fd, struct iovec *iov, int niov)
{
#if defined(__linux__) && defined(MSG_NOSIGNAL)
        struct msghdr msg;

        memset(&msg, 0, sizeof(msg));
        msg.msg_iov = iov;
        msg.msg_iovlen = niov;
        return sendmsg(fd, &msg, MSG_NOSIGNAL);
#else
        return writev(fd, iov, niov);
#endif
}

int
smb2_write_to_socket(struct smb2_context *smb2)
{
        struct smb2_pdu *pdu;

        if (!SMB2_VALID_SOCKET(smb2->fd)) {
                smb2_set_error(smb2, "trying to write but not connected");
                return -1;
        }
        if (smb2->send_broken) {
                smb2_set_error(smb2, "A request was cancelled when only a "
                               "part of it was sent");
                return -1;
        }
        while ((pdu = smb2->outqueue) != NULL) {
                struct iovec iov[SMB2_MAX_VECTORS] _U_;
                struct iovec *tmpiov;
                struct smb2_pdu *tmp_pdu;
                size_t num_done = pdu->out.num_done;
                int i, niov = 1;
                ssize_t count;
                uint32_t spl = 0, tmp_spl, credit_charge;

                credit_charge = smb2_get_credit_charge(smb2, pdu);
                if (credit_charge > (uint32_t)smb2->credits) {
                        return 0;
                }

                if (pdu->seal) {
                        niov = 2;
                        spl = pdu->crypt_len;
                        iov[1].iov_base = pdu->crypt;
                        iov[1].iov_len  = pdu->crypt_len;
                } else {
                        /* Copy all the vectors from all PDUs in the
                         * compound set.
                         */
                        for (tmp_pdu = pdu; tmp_pdu;
                             tmp_pdu = tmp_pdu->next_compound) {
                                if (niov + tmp_pdu->out.niov > SMB2_MAX_VECTORS) {
                                        smb2_set_error(smb2, "Compound too "
                                                       "large: more than %d "
                                                       "io vectors.",
                                                       SMB2_MAX_VECTORS);
                                        return -1;
                                }
                                for (i = 0; i < tmp_pdu->out.niov;
                                     i++, niov++) {
                                        iov[niov].iov_base = tmp_pdu->out.iov[i].buf;
#if defined(_WIN32) || defined(_XBOX)
                                        iov[niov].iov_len = (unsigned long)tmp_pdu->out.iov[i].len;
#else
                                        iov[niov].iov_len = (size_t)tmp_pdu->out.iov[i].len;
#endif
                                        spl += (uint32_t)tmp_pdu->out.iov[i].len;
                                }
                        }
                }

                /* Add the SPL vector as the first vector */
                tmp_spl = htobe32(spl);
                iov[0].iov_base = &tmp_spl;
                iov[0].iov_len = SMB2_SPL_SIZE;

                tmpiov = iov;

                /* Skip the vectors we have already written */
                while (num_done >= tmpiov->iov_len) {
                        num_done -= tmpiov->iov_len;
                        tmpiov++;
                        niov--;
                }

                /* Adjust the first vector to send */
                tmpiov->iov_base = (char *)tmpiov->iov_base + num_done;
#if defined(_WIN32) || defined(_XBOX)
                tmpiov->iov_len -= (unsigned long)num_done;
#else
                tmpiov->iov_len -= (size_t)num_done;
#endif
#ifdef HAVE_LIBQUIC
                if (smb2->quic) {
                        count = smb2_quic_writev(smb2, tmpiov, niov);
                } else
#endif
#ifdef HAVE_LIBRDMACM
                if (smb2->rdma) {
                        count = smb2_rdma_writev(smb2, tmpiov, niov);
                } else
#endif
                count = smb2_socket_writev(smb2->fd, tmpiov, niov);

                if (count == -1) {
#if defined(_WIN32) || defined(_XBOX)
                        int err = WSAGetLastError();
                        if (err == WSAEINTR || err == WSAEWOULDBLOCK) {
#else
                        int err = errno;
                        if (err == EAGAIN || err == EWOULDBLOCK) {
#endif
                                return 0;
                        }
                        if (smb2_peer_closed(err)) {
                                smb2_set_error(smb2, "Write to socket failed, "
                                               "remote closed connection.");
                                return -1;
                        }
                        smb2_set_error(smb2, "Error when writing to "
                                       "socket :%d", err);
                        return -1;
                }

                pdu->out.num_done += (size_t)count;

                if (pdu->out.num_done == SMB2_SPL_SIZE + spl) {
                        SMB2_LIST_REMOVE(&smb2->outqueue, pdu);
                        smb2_change_events(smb2, smb2->fd, smb2_which_events(smb2));
                        while (pdu) {
                                tmp_pdu = pdu->next_compound;

                                /* As we have now sent all the PDUs we
                                 * can remove the chaining.
                                 * On the receive side we will treat all
                                 * PDUs as individual PDUs.
                                 */
                                pdu->next_compound = NULL;

                                /* Sent, and never sent again */
                                free(pdu->crypt);
                                pdu->crypt = NULL;

                                if (!smb2_is_server(smb2)) {
                                        smb2->credits -= smb2_get_real_credit_charge_for_one_pdu(smb2, &pdu->header);
                                        if (pdu->header.command == SMB2_CANCEL) {
                                                /*
                                                 * The server never sends a reply to a
                                                 * CANCEL request, so there is nothing to
                                                 * correlate on the wait queue. Complete
                                                 * it locally now that it has been sent.
                                                 */
                                                if (pdu->cb) {
                                                        pdu->cb(smb2, 0, NULL, pdu->cb_data);
                                                }
                                                smb2_free_pdu(smb2, pdu);
                                        } else {
                                                /* queue requests we send to correlate replies with */
                                                SMB2_LIST_ADD_END(&smb2->waitqueue, pdu);
                                        }
                                }
                                else {
                                        /* alway allow writing replies */
                                        smb2->credits = 128;
                                        /* no longer need this reply we've sent */
                                        smb2_free_pdu(smb2, pdu);
                                }
                                pdu = tmp_pdu;
                        }
                }
        }
        return 0;
}

static int
smb2_reply_matches_request(struct smb2_context *smb2, struct smb2_pdu *pdu)
{
        if (pdu->header.command != smb2->hdr.command) {
                smb2_set_error(smb2, "Reply for command %d has the MessageId "
                               "of a command %d request",
                               smb2->hdr.command, pdu->header.command);
                return -1;
        }
        return 0;
}

/*
 * Bytes left to read in the current PDU, or in the current element of a
 * compound chain. Returns -1 if NextCommand points past the end of the PDU.
 */
static int64_t
smb2_pdu_bytes_left(struct smb2_context *smb2)
{
        int64_t left, elem;

        left = (int64_t)smb2->spl + SMB2_SPL_SIZE - (int64_t)smb2->in.num_done;
        /* We never read the SPL when handling decrypted payloads. */
        if (smb2->enc) {
                left -= SMB2_SPL_SIZE;
        }
        if (smb2->hdr.next_command == 0) {
                return left;
        }
        elem = (int64_t)smb2->hdr.next_command -
                (SMB2_HEADER_SIZE + (int64_t)smb2->in.num_done -
                 (int64_t)smb2->payload_offset);
        if (elem > left) {
                return -1;
        }
        return elem;
}

/*
 * An unsolicited oplock or lease break notification (MS-SMB2 2.2.23) carries
 * MessageId 0xFFFFFFFFFFFFFFFF and belongs to no session, so servers send it
 * neither signed nor encrypted (Samba and Windows both do). It must still be
 * accepted on a signed or encrypted session, or the first break closes the
 * connection.
 */
static int
smb2_is_break_notification(const struct smb2_header *hdr)
{
        return hdr->command == SMB2_OPLOCK_BREAK &&
                hdr->message_id == 0xffffffffffffffffULL &&
                (hdr->flags & SMB2_FLAGS_SERVER_TO_REDIR);
}

/*
 * The reply to an ECHO that smb2_echo_async() sent outside the session: there
 * is no key to sign or encrypt it with. pdu is the request, or NULL when it
 * has timed out and the reply is about to be skipped.
 */
static int
smb2_is_sessionless_echo_reply(struct smb2_context *smb2, struct smb2_pdu *pdu)
{
        return !smb2_is_server(smb2) &&
                smb2->hdr.command == SMB2_ECHO &&
                smb2->hdr.status != SMB2_STATUS_PENDING &&
                (pdu == NULL || (pdu->header.command == SMB2_ECHO &&
                                 pdu->header.session_id == 0));
}

typedef ssize_t (*read_func)(struct smb2_context *smb2,
                             const struct iovec *iov, int iovcnt);

/*
 * After a reply that was skipped rather than processed: read the next
 * header if the chain goes on and return 1, or finish the chain and
 * return 0. -1 on error.
 */
static int
smb2_skip_to_next_element(struct smb2_context *smb2)
{
        if (smb2->hdr.next_command == 0) {
                smb2->in.num_done = 0;
                return 0;
        }
        smb2->recv_state = SMB2_RECV_HEADER;
        if (smb2_add_iovector(smb2, &smb2->in, &smb2->header[0],
                              SMB2_HEADER_SIZE, NULL) == NULL) {
                smb2_set_error(smb2, "Too many I/O vectors when adding "
                               "chained header");
                return -1;
        }
        return 1;
}

/* SMB1 header, WordCount and ByteCount */
#define SMB1_NEGOTIATE_MIN_SIZE 35

static int smb2_read_data(struct smb2_context *smb2, read_func func)
{
        struct iovec iov[SMB2_MAX_VECTORS] _U_;
        struct iovec *tmpiov;
        int i, niov, is_chained;
        size_t num_done;
        static char smb3tfrm[4] = {0xFD, 'S', 'M', 'B'};
        static char smb1_magic[4] = {0xFF, 'S', 'M', 'B'};
        struct smb2_pdu *pdu = smb2->pdu;
        ssize_t count;
        uint32_t hdr_len;
        int len;

read_more_data:
        num_done = smb2->in.num_done;

        /* Copy all the current vectors to our work vector */
        niov = smb2->in.niov;
        for (i = 0; i < niov; i++) {
                iov[i].iov_base = smb2->in.iov[i].buf;
#if defined(_WIN32) || defined(_XBOX)
                iov[i].iov_len = (unsigned long)smb2->in.iov[i].len;
#else
                iov[i].iov_len = (size_t)smb2->in.iov[i].len;
#endif
        }
        tmpiov = iov;

        /* Skip the vectors we have already read.
         *
         * The niov test is not redundant: a zero length vector, or a state
         * where we have already read everything we asked for, makes this
         * walk past the last populated entry and start reading iov_len out
         * of uninitialised stack, for as long as it keeps finding zeros.
         * Every caller below is supposed to have queued something left to
         * read, so if there is nothing, that is a bug rather than an
         * on-the-wire condition.
         */
        while (niov > 0 && num_done >= tmpiov->iov_len) {
                num_done -= tmpiov->iov_len;
                tmpiov++;
                niov--;
        }
        if (niov <= 0) {
                smb2_set_error(smb2, "No io vectors left to read into");
                return -1;
        }

        /* Adjust the first vector to read */
        tmpiov->iov_base = (char *)tmpiov->iov_base + num_done;
#if defined(_WIN32) || defined(_XBOX)
        tmpiov->iov_len -= (unsigned long)num_done;
#else
        tmpiov->iov_len -= (size_t)num_done;
#endif
        /* Read into our trimmed iovectors */
        count = func(smb2, tmpiov, niov);
        if (count < 0) {
#if defined(_WIN32) || defined(_XBOX)
                int err = WSAGetLastError();
                if (err == WSAEINTR || err == WSAEWOULDBLOCK) {
#else
                int err = errno;
                if (err == EINTR || err == EAGAIN || err == EWOULDBLOCK) {
#endif
                        return -EAGAIN;
                }
                if (smb2_peer_closed(err)) {
                        smb2_set_error(smb2, "Read from socket failed, "
                                       "remote closed connection.");
                        return -1;
                }
                smb2_set_error(smb2, "Read from socket failed, "
                               "errno:%d. Closing socket.", err);
                return -1;
        }
        if (count > 0) {
                smb2->last_read = time(NULL);
        }
        if (count == 0) {
                /* remote side has closed the socket. */
                smb2_set_error(smb2, "Read from socket failed, "
                               "remote closed connection.");
                return -1;
        }
        smb2->in.num_done += (size_t)count;

        if (smb2->in.num_done < smb2->in.total_size) {
                goto read_more_data;
        }

        /* At this point we have all the data we need for the current phase */
        switch (smb2->recv_state) {
        case SMB2_RECV_SPL:
                smb2->spl = be32toh(smb2->spl);
                /*
                 * The SPL is fully controlled by the peer and is used all over
                 * this function to compute buffer sizes and remaining byte
                 * counts. Reject anything that can not describe at least a
                 * bare SMB2 header, or that is large enough to be a memory
                 * exhaustion vector, before we act on it.
                 */
                /*
                 * A server must also take an SMB1 NEGOTIATE, which can be
                 * shorter than an SMB2 header: a Windows client offering
                 * only SMB2 dialects sends 58 bytes.
                 */
                hdr_len = SMB2_HEADER_SIZE;
                if (smb2_is_server(smb2) && smb2->spl >= SMB1_NEGOTIATE_MIN_SIZE &&
                    smb2->spl < SMB2_HEADER_SIZE) {
                        hdr_len = smb2->spl;
                }
                if (smb2->spl < hdr_len ||
                    smb2->spl > smb2_recv_pdu_cap(smb2)) {
                        smb2_set_error(smb2, "Invalid session packet length "
                                       "%u in PDU", smb2->spl);
                        return -1;
                }
                smb2->recv_state = SMB2_RECV_HEADER;
                if (smb2_add_iovector(smb2, &smb2->in, &smb2->header[0],
                                  hdr_len, NULL) == NULL) {
                        smb2_set_error(smb2, "Too many I/O vectors when adding header");
                        return -1;
                }
                goto read_more_data;
        case SMB2_RECV_HEADER:
                smb2->header_iov = smb2->in.niov - 1;
                if (smb2->in.iov[smb2->in.niov - 1].len < SMB2_HEADER_SIZE &&
                    memcmp(smb2->in.iov[smb2->in.niov - 1].buf, smb1_magic, 4)) {
                        smb2_set_error(smb2, "Invalid session packet length "
                                       "%u in PDU", smb2->spl);
                        return -1;
                }
                if (!memcmp(smb2->in.iov[smb2->in.niov - 1].buf, smb3tfrm, 4)) {
                        {
                                /* validate the transform header before allocating for its payload */
                                const uint8_t *th = smb2->in.iov[smb2->in.niov - 1].buf;
                                uint32_t orig_size;
                                uint16_t th_flags;
                                uint64_t th_session;

                                memcpy(&orig_size, &th[36], 4);
                                orig_size = le32toh(orig_size);
                                memcpy(&th_flags, &th[42], 2);
                                th_flags = le16toh(th_flags);
                                memcpy(&th_session, &th[44], 8);
                                th_session = le64toh(th_session);
                                if (!smb2->enc_keys_ready) {
                                        smb2_set_error(smb2, "Transform header "
                                                       "received before the "
                                                       "encryption keys exist");
                                        return -1;
                                }
                                if (th_flags != 0x0001) {
                                        smb2_set_error(smb2, "Transform header "
                                                       "flags 0x%04x are not "
                                                       "'encrypted'", th_flags);
                                        return -1;
                                }
                                if (th_session != smb2->session_id) {
                                        smb2_set_error(smb2, "Transform header "
                                                       "for another session");
                                        return -1;
                                }
                                if (smb2->spl < 52 ||
                                    orig_size != smb2->spl - 52 ||
                                    orig_size < SMB2_HEADER_SIZE) {
                                        smb2_set_error(smb2, "Transform header "
                                                       "OriginalMessageSize %u "
                                                       "does not match its "
                                                       "payload", orig_size);
                                        return -1;
                                }
                        }
                        /*
                         * We have already read SMB2_HEADER_SIZE bytes, of
                         * which the first 52 are the transform header and the
                         * remaining 12 are the start of the encrypted payload
                         * that we copy into the payload buffer below. The
                         * buffer must therefore be able to hold those 12
                         * bytes.
                         */
                        if (smb2->spl < 52 + 12) {
                                smb2_set_error(smb2, "Transform header PDU is "
                                               "too short: %u", smb2->spl);
                                return -1;
                        }
                        smb2->in.iov[smb2->in.niov - 1].len = 52;
                        len = smb2->spl - 52;
                        smb2->in.total_size -= 12;
                        {
                                uint8_t *tmp = malloc(len);
                                if (tmp == NULL) {
                                        smb2_set_error(smb2, "malloc failed while adding TRFM payload");
                                        return -1;
                                }
                                if (smb2_add_iovector(smb2, &smb2->in,tmp,len, free) == NULL) {
                                        smb2_set_error(smb2, "Failed to add iovector for TRFM payload");
                                        return -1;
                                }
                        }
                        memcpy(smb2->in.iov[smb2->in.niov - 1].buf,
                               &smb2->in.iov[smb2->in.niov - 2].buf[52], 12);
                        smb2->recv_state = SMB2_RECV_TRFM;
                        goto read_more_data;
                }
                /* a server encrypts its responses once the client encrypts */
                if (smb2_is_server(smb2) && smb2->enc != NULL) {
                        smb2->seal = 1;
                }
                if (smb2_decode_header(smb2, &smb2->in.iov[smb2->in.niov - 1],
                                       &smb2->hdr) != 0) {
                        smb2_set_error(smb2, "Failed to decode smb2 "
                                       "header: %s", smb2_get_error(smb2));
                        return -1;
                }
                /* once sealing keys exist, refuse any PDU that did not arrive inside a transform,
                 * except a break notification, which a server never encrypts, and the reply to an ECHO
                 * that we sent outside the session */
                if (!smb2_is_server(smb2) && smb2->seal &&
                    smb2->enc_keys_ready && smb2->enc == NULL &&
                    !smb2_is_sessionless_echo_reply(smb2,
                                smb2_find_pdu(smb2, smb2->hdr.message_id)) &&
                    !smb2_is_break_notification(&smb2->hdr)) {
                        smb2_set_error(smb2, "Unencrypted PDU received on an "
                                       "encrypted session");
                        return -1;
                }
                /* if serving, and this is an smb1 negotiate, just short-circuit and flush
                 * any remaining data on input and call the callback */
                if (smb2_is_server(smb2) && smb2->hdr.command == SMB1_NEGOTIATE) {
                        uint8_t flusher[32];
                        struct iovec fiov;

                        if (smb2->in.num_done != SMB2_SPL_SIZE +
                            smb2->in.iov[smb2->in.niov - 1].len) {
                                smb2_set_error(smb2, "SMB1 NEGOTIATE inside a "
                                               "compound");
                                return -1;
                        }
                        fiov.iov_base = (char *)flusher;
                        fiov.iov_len = sizeof(flusher);
                        do {
                                count = func(smb2, &fiov, 1);
                                if (count < 0) {
#if defined(_WIN32) || defined(_XBOX)
                                        int err = WSAGetLastError();
                                        if (err == WSAEINTR || err == WSAEWOULDBLOCK) {
#else
                                        int err = errno;
                                        if (err == EINTR || err == EAGAIN || err == EWOULDBLOCK) {
#endif
                                                count = 0;
                                        }
                                }
                        }
                        while (count > 0);

                        /* put on wait queue so queue_pdu doesn't complain */
                        SMB2_LIST_ADD_END(&smb2->waitqueue, pdu);

                        smb2->in.num_done = 0;
                        pdu->cb(smb2, smb2->hdr.status, pdu->payload, pdu->cb_data);
                        smb2->pdu = NULL;
                        smb2->pdu = smb2->next_pdu;
                        smb2->next_pdu = NULL;
                        return 0;
                }
                /* Record the offset for the start of payload data. */
                smb2->payload_offset = smb2->in.num_done;

                if (!smb2_is_server(smb2)) {
                        smb2->credits += smb2->hdr.credit_request_response;
                        /* Keep the balance within the credit window we can request. */
                        if (smb2->credits > MAX_CREDITS) {
                                smb2->credits = MAX_CREDITS;
                        }
                        /* Got credit, recheck if there are pending pdu to be sent. */
                        smb2_change_events(smb2, smb2->fd, smb2_which_events(smb2));
                }

                if (!smb2_is_server(smb2) && !(smb2->hdr.flags & SMB2_FLAGS_SERVER_TO_REDIR)) {
                        smb2_set_error(smb2, "received non-reply");
                        return -1;
                }
                else if (smb2_is_server(smb2) && (smb2->hdr.flags & SMB2_FLAGS_SERVER_TO_REDIR)) {
                        smb2_set_error(smb2, "received non-request");
                        return -1;
                }
                if (smb2->hdr.status == SMB2_STATUS_PENDING) {
                        /* Pending. Just treat the rest of the data as
                         * padding then check for and skip processing below.
                         * We will eventually receive a proper reply for this
                         * request sometime later.
                         */

                        /* The rest of this element only: a compound goes
                         * on with the next one. */
                        len = smb2_pdu_bytes_left(smb2);
                        /*
                         * A header-only interim response (an SPL of exactly
                         * SMB2_HEADER_SIZE, which passes the SPL check
                         * above) leaves no padding at all. Queueing a zero
                         * length vector for it would leave num_done equal to
                         * total_size and send the skip loop off the end of
                         * the work array, so just finish the PDU here.
                         */
                        if (len < 0) {
                                smb2_set_error(smb2, "Negative number of PAD "
                                               "bytes in PENDING reply");
                                return -1;
                        }
                        if (len == 0) {
                                /* Nothing to skip, so this interim reply is
                                 * already complete. Finish it here rather
                                 * than falling through the shared tail
                                 * below, which assumes at least two input
                                 * vectors and would reject a decrypted
                                 * header-only PDU, where the only vector is
                                 * the header itself.
                                 */
                                if (!smb2_is_server(smb2)) {
                                        pdu = smb2_find_pdu(smb2,
                                                        smb2->hdr.message_id);
                                        if (pdu != NULL &&
                                            smb2_reply_matches_request(smb2, pdu)) {
                                                return -1;
                                        }
                                        if (pdu != NULL &&
                                            (smb2->hdr.flags & SMB2_FLAGS_ASYNC_COMMAND)) {
                                                /*
                                                 * Remember the AsyncId from this
                                                 * interim response so the request
                                                 * can still be cancelled correctly
                                                 * (MS-SMB2 2.2.30). The final reply
                                                 * is still correlated by MessageId,
                                                 * so the pdu stays on the wait
                                                 * queue as-is.
                                                 */
                                                pdu->header.flags |= SMB2_FLAGS_ASYNC_COMMAND;
                                                pdu->header.async.async_id = smb2->hdr.async.async_id;
                                        }
                                        if (smb2->passthrough && pdu) {
                                                pdu->cb(smb2, smb2->hdr.status,
                                                        pdu->payload,
                                                        pdu->cb_data);
                                        }
                                }
                                switch (smb2_skip_to_next_element(smb2)) {
                                case 0: return 0;
                                case 1: goto read_more_data;
                                default: return -1;
                                }
                        }
                        /* Add padding before the next PDU */
                        smb2->recv_state = SMB2_RECV_PAD;
                        {
                                uint8_t *tmp = malloc(len);
                                if (tmp == NULL) {
                                        smb2_set_error(smb2, "malloc failed while adding PENDING padding");
                                        return -1;
                                }
                                if (smb2_add_iovector(smb2, &smb2->in,tmp, len, free) == NULL) {
                                        return -1;
                                }
                        }
                        goto read_more_data;
                }

                if (smb2_is_server(smb2)) {
                        pdu = smb2->pdu;
                        if (!pdu) {
                                smb2_set_error(smb2, "no pdu for request");
                                return -1;
                        }
                        /* set the pdu header's message id to the request's id and
                        *  the tree id to the request's tree id
                        */
                        pdu->header.message_id = smb2->hdr.message_id;
                        if (!(smb2->hdr.flags & SMB2_FLAGS_ASYNC_COMMAND)) {
                                pdu->header.sync.tree_id = smb2->hdr.sync.tree_id;
                        }
                        /* if the session is properly opened then we could get
                         * any request from the client, so use the header's command
                         * not the pdu's command for the rest of input
                         */
                        /* SESSION_SETUP too: once a session exists, a new one was parsed as the
                         * TREE_CONNECT the placeholder pdu stands for, and the connection dropped */
                        if (smb2->hdr.command >= SMB2_SESSION_SETUP) {
                                pdu->header.command = smb2->hdr.command;
                        }
                        pdu->header.credit_charge = smb2->hdr.credit_charge;
                        pdu->header.credit_request_response = smb2->hdr.credit_request_response;
                } else {
                        if ((smb2->hdr.command != SMB2_OPLOCK_BREAK) ||
                                        (smb2->hdr.message_id != 0xffffffffffffffffULL)) {
                                if (smb2->pdu) {
                                        smb2_free_pdu(smb2, smb2->pdu);
                                        smb2->pdu = NULL;
                                }
                                pdu = smb2->pdu = smb2_find_pdu(smb2, smb2->hdr.message_id);
                                if (pdu == NULL) {
                                        len = smb2_pdu_bytes_left(smb2);
                                        if (len < 0 || (uint32_t)len > smb2_recv_pdu_cap(smb2)) {
                                                smb2_set_error(smb2, "no matching PDU found");
                                                return -1;
                                        }
                                        /* As in the PENDING case above, a
                                         * header-only reply leaves nothing
                                         * to skip, so do not queue an empty
                                         * vector for it.
                                         */
                                        if (len == 0) {
                                                switch (smb2_skip_to_next_element(smb2)) {
                                                case 0: return 0;
                                                case 1: goto read_more_data;
                                                default: return -1;
                                                }
                                        }
                                        smb2->recv_state = SMB2_RECV_UNKNOWN;
                                        {
                                                uint8_t *tmp = malloc(len);
                                                if (tmp == NULL) {
                                                        smb2_set_error(smb2, "malloc failed while adding UNKNOWN padding");
                                                        return -1;
                                                }
                                                if (smb2_add_iovector(smb2, &smb2->in, tmp, len, free) == NULL) {
                                                        return -1;
                                                }
                                        }
                                        goto read_more_data;
                                }
                                /*
                                 * Related compound requests must receive replies
                                 * in order.
                                 *
                                 * Unrelated compound requests are independent and
                                 * may receive replies in any order.
                                 */
                                /* On these errors the pdu is still on the
                                 * waitqueue, so leave it to be completed
                                 * from there with the rest of its compound. */
                                if (!pdu->unrelated_compound &&
                                    pdu->prev_compound_mid &&
                                    smb2_find_pdu(smb2, pdu->prev_compound_mid)) {
                                        smb2_set_error(smb2, "compound reply received out of order");
                                        smb2->pdu = NULL;
                                        return -1;
                                }
                                if (smb2_reply_matches_request(smb2, pdu)) {
                                        smb2->pdu = NULL;
                                        return -1;
                                }

                                SMB2_LIST_REMOVE(&smb2->waitqueue, pdu);
                        } else {
                                /* oplock and lease break notifications won't have a pdu so make one
                                 * oplock replies (that are NOT notifications, i.e. have a valid message_id)
                                 * are normal replies handled above */
                                pdu = smb2->pdu;
                                if (!pdu) {
                                        pdu = smb2->pdu = smb2_allocate_pdu(smb2, SMB2_OPLOCK_BREAK,
                                                smb2_oplock_break_notify,  NULL);
                                }
                                if (pdu == NULL) {
                                       smb2_set_error(smb2, "can not alloc pdu");
                                       return -1;
                                }
                        }
                }

                /*
                 * Servers differ in which copychunk errors they send in the
                 * IOCTL reply format: Windows and chimera send
                 * STATUS_ACCESS_DENIED as a plain error reply, Samba as an
                 * IOCTL reply, and ksmbd uses STATUS_UNEXPECTED_IO_ERROR.
                 * Only the size of the body tells them apart.
                 */
                if (!smb2_is_server(smb2) &&
                    pdu->header.command == SMB2_IOCTL) {
                        pdu->ioctl_reply_format =
                                smb2_ioctl_errors_may_use_reply_format(
                                        pdu->ctl_code) &&
                                smb2_pdu_bytes_left(smb2) >=
                                        (SMB2_IOCTL_REPLY_SIZE & 0xfffe);
                }

                len = smb2_get_fixed_size(smb2, pdu);
                if (((int)len) < 0) {
                        smb2_set_error(smb2, "can not determine fixed size");
                        return -1;
                }

                smb2->recv_state = SMB2_RECV_FIXED;
                {
                        size_t alen = len & 0xfffe;
                        uint8_t *tmp = malloc(alen);
                        if (tmp == NULL) {
                                smb2_set_error(smb2, "malloc failed while adding FIXED payload");
                                return -1;
                        }
                        if (smb2_add_iovector(smb2, &smb2->in,
                                  tmp,
                                  alen, free) == NULL) {
                                return -1;
                        }
                }
                goto read_more_data;
        case SMB2_RECV_FIXED:
                len = smb2_process_payload_fixed(smb2, pdu);
                if (len < 0) {
                        smb2_set_error(smb2, "Failed to parse fixed part of "
                                       "command payload. %s",
                                       smb2_get_error(smb2));
                        return -1;
                }
                if (len > smb2_pdu_bytes_left(smb2)) {
                        smb2_set_error(smb2, "Variable part of command payload "
                                       "extends beyond the end of the PDU");
                        return -1;
                }

                /* Add application provided iovectors */
                if (len) {
                        for (i = 0; i < pdu->in.niov; i++) {
                                size_t num = pdu->in.iov[i].len;

                                if (num > (size_t)len) {
                                        num = (size_t)len;
                                }
                                if (smb2_add_iovector(smb2, &smb2->in,
                                                  pdu->in.iov[i].buf,
                                                  num, NULL) == NULL) {
                                        return -1;
                                }
                                len -= num;

                                if (len == 0) {
                                        smb2->recv_state = SMB2_RECV_VARIABLE;
                                        goto read_more_data;
                                }
                        }
                        if (len > 0) {
                                smb2->recv_state = SMB2_RECV_VARIABLE;
                                {
                                        uint8_t *tmp = malloc(len);
                                        if (tmp == NULL) {
                                                smb2_set_error(smb2, "malloc failed while adding VARIABLE tail");
                                                return -1;
                                        }
                                        if (smb2_add_iovector(smb2, &smb2->in,
                                                  tmp,
                                                  len, free) == NULL) {
                                                return -1;
                                        }
                                }
                                goto read_more_data;
                        }
                }

                /* Check for padding */
                len = smb2_pdu_bytes_left(smb2);
                if (len < 0) {
                        smb2_set_error(smb2, "Negative number of PAD bytes "
                                       "encountered during PDU decode of"
                                       "fixed payload");
                        return -1;
                }
                if (len > 0) {
                        /* Add padding before the next PDU */
                        smb2->recv_state = SMB2_RECV_PAD;
                        {
                                uint8_t *tmp = malloc(len);
                                if (tmp == NULL) {
                                        smb2_set_error(smb2, "malloc failed while adding PAD");
                                        return -1;
                                }
                                if (smb2_add_iovector(smb2, &smb2->in,
                                          tmp,
                                          len, free) == NULL) {
                                        return -1;
                                }
                        }
                        goto read_more_data;
                }

                /* If len == 0 it means there is no padding and we are finished
                 * reading this PDU */
                break;
        case SMB2_RECV_VARIABLE:
                if (smb2_process_payload_variable(smb2, pdu) < 0) {
                        smb2_set_error(smb2, "Failed to parse variable part of "
                                       "command payload. %s",
                                       smb2_get_error(smb2));
                        return -1;
                }

                /* Check for padding */
                len = smb2_pdu_bytes_left(smb2);
                if (len < 0) {
                        smb2_set_error(smb2, "Negative number of PAD bytes "
                                       "encountered during PDU decode of"
                                       "variable payload");
                        return -1;
                }
                if (len > 0) {
                        /* Add padding before the next PDU */
                        smb2->recv_state = SMB2_RECV_PAD;
                        uint8_t * tmp = malloc(len);
                        if (tmp == NULL) {
                            smb2_set_error(smb2, "malloc failed while adding PAD");
                            return -1;
                        }
                        if (smb2_add_iovector(smb2, &smb2->in,
                                              tmp,
                                              len, free) == NULL) {
                                smb2_set_error(smb2, "Failed to add iovector for PAD");
                                return -1;
                        }
                        goto read_more_data;
                }

                /* If len == 0 it means there is no padding and we are finished
                 * reading this PDU */
                break;
        case SMB2_RECV_PAD:
                /* We are finished reading all the data and padding for this
                 * PDU. Break out of the switch and invoke the callback.
                 */
                break;
        case SMB2_RECV_TRFM:
                /* We are finished reading the full payload for the
                 * encrypted packet.
                 */
                smb2->in.num_done = 0;
                if (smb3_decrypt_pdu(smb2)) {
                        smb2_set_error(smb2, "Failed to decrypyt pdu");
                        return -1;
                }
                /* We are all done now with this PDU. Reset num_done to 0
                 * and restart with a new SPL for the next chain.
                 */
                return 0;
        case SMB2_RECV_UNKNOWN:
                /* We have finished reading the payload the the unknown reply we
                 * just received. As it is not matching anything we are waiting on
                 * there is no PDU associated with this and thus nothing else we need
                 * to do.
                 */
                switch (smb2_skip_to_next_element(smb2)) {
                case 0: return 0;
                case 1: goto read_more_data;
                default: return -1;
                }
        }

        if (smb2->in.niov < 2) {
                smb2_set_error(smb2, "Too few io vectors in received PDU.");
                return -1;
        }

        if (smb2->hdr.status == SMB2_STATUS_PENDING) {
                /* This was a pending command. Just ignore it and proceed
                 * to read the next chain.
                 */
                if (!smb2_is_server(smb2)) {
                        pdu = smb2_find_pdu(smb2, smb2->hdr.message_id);
                        if (pdu != NULL &&
                            smb2_reply_matches_request(smb2, pdu)) {
                                return -1;
                        }
                        if (pdu != NULL &&
                            (smb2->hdr.flags & SMB2_FLAGS_ASYNC_COMMAND)) {
                                /*
                                 * Remember the AsyncId from this interim
                                 * response so the request can still be
                                 * cancelled correctly (MS-SMB2 2.2.30). The
                                 * final reply is still correlated by
                                 * MessageId, so the pdu stays on the wait
                                 * queue as-is.
                                 */
                                pdu->header.flags |= SMB2_FLAGS_ASYNC_COMMAND;
                                pdu->header.async.async_id = smb2->hdr.async.async_id;
                        }
                        if (smb2->passthrough) {
                                if (pdu == NULL) {
                                        smb2_set_error(smb2, "no matching PDU found");
                                }
                                else
                                {
                                        /* need to pass all pdus through note we do not free
                                        * the pdu or delist the request */
                                        pdu->cb(smb2, smb2->hdr.status, pdu->payload, pdu->cb_data);
                                }
                        }
                }
                switch (smb2_skip_to_next_element(smb2)) {
                case 0: return 0;
                case 1: goto read_more_data;
                default: return -1;
                }
        }

        /* We don't yet have the signing key until later, once session
         * setup has completed, so we can not yet verify the signature
         * of the final leg of session setup. NEGOTIATE is exempt for the
         * same reason, and a PDU that arrived inside a transform header has
         * already been authenticated by the AEAD tag.
         *
         * Everything else has to be signed once signing is in effect. Note
         * that we must not make the check itself conditional on
         * SMB2_FLAGS_SIGNED: that flag lives in the very header we are
         * trying to authenticate, so treating a cleared flag as "nothing to
         * verify" lets anyone on the path strip it from a forged PDU and
         * bypass signing entirely. MS-SMB2 3.2.5.1.3 requires us to drop
         * such a message instead.
         */
        /*
         * A server answers a request for a session it has retired (see
         * smb2_general_client_request_cb()) with STATUS_USER_SESSION_DELETED
         * and never executes it, so there is no key to check it with and
         * nothing to protect.
         */
        /* A server verifies a signed request (and signs its reply) also
         * when the session is not signed (MS-SMB2 3.3.5.2.4, 3.3.4.1.1). */
        smb2->request_signed = smb2_is_server(smb2) &&
                (smb2->hdr.flags & SMB2_FLAGS_SIGNED) &&
                smb2->session_key_size &&
                (smb2->hdr.command != SMB2_NEGOTIATE) &&
                (smb2->hdr.command != SMB2_SESSION_SETUP) &&
                smb2->hdr.session_id == smb2->session_id &&
                !smb2->enc;
        if ((smb2->sign || smb2->request_signed) &&
            (smb2->hdr.command != SMB2_NEGOTIATE) &&
            (smb2->hdr.command != SMB2_SESSION_SETUP) &&
            !smb2_is_sessionless_echo_reply(smb2, pdu) &&
            !(smb2_is_server(smb2) && smb2->hdr.session_id != smb2->session_id) &&
            /* a server that no longer has the session has no key to sign
             * this with: the status is passed on (Samba does the same) */
            !(!smb2_is_server(smb2) && smb2->hdr.status == SMB2_STATUS_USER_SESSION_DELETED) &&
            /* a break notification has no session, so there is no key to sign it with; one that does
             * carry a signature is still verified */
            !(!smb2_is_server(smb2) && smb2_is_break_notification(&smb2->hdr) &&
              !(smb2->hdr.flags & SMB2_FLAGS_SIGNED)) &&
            !smb2->enc) {
                struct smb2_iovec *header = &smb2->in.iov[smb2->header_iov];
                uint8_t signature[16] _U_;

                if (!(smb2->hdr.flags & SMB2_FLAGS_SIGNED)) {
                        smb2_set_error(smb2, "PDU for command %d is not "
                                       "signed but signing is required",
                                       smb2->hdr.command);
                        return -1;
                }
                memcpy(&signature[0], header->buf + 48, 16);
                if (smb2_calc_signature(smb2, header->buf + 48,
                                        header,
                                        smb2->in.niov - smb2->header_iov) < 0) {
                        smb2_set_error(smb2, "Signature calc failed.");
                        return -1;
                }
                if (memcmp(&signature[0], header->buf + 48, 16)) {
                        smb2_set_error(smb2, "Wrong signature in received "
                                       "PDU");
                        return -1;
                }
        }

        is_chained = smb2->hdr.next_command;

        if (smb2_is_server(smb2)) {
                /* queue requests to correlate our replies we send back later */
                SMB2_LIST_ADD_END(&smb2->waitqueue, pdu);
                pdu->cb(smb2, smb2->hdr.status, pdu->payload, pdu->cb_data);
                smb2->pdu = smb2->next_pdu;
                smb2->next_pdu = NULL;
        } else {
                if (pdu->cb) {
                        pdu->cb(smb2, smb2->hdr.status, pdu->payload, pdu->cb_data);
                }
                if (!pdu->caller_frees_pdu) {
                        smb2_free_pdu(smb2, pdu);
                }
                smb2->pdu = NULL;
        }

        if (is_chained) {
                smb2->recv_state = SMB2_RECV_HEADER;
                if (smb2_add_iovector(smb2, &smb2->in, &smb2->header[0],
                                  SMB2_HEADER_SIZE, NULL) == NULL) {
                        smb2_set_error(smb2, "Too many I/O vectors when adding chained header");
                        return -1;
                }
                goto read_more_data;
        }

        /* We are all done now with this chain. Reset num_done to 0
         * and restart with a new SPL for the next chain.
         */
        smb2->in.num_done = 0;

        return 0;
}

static ssize_t smb2_readv_from_socket(struct smb2_context *smb2,
                                      const struct iovec *iov, int iovcnt)
{
        ssize_t rc;

#ifdef HAVE_LIBRDMACM
        if (smb2->rdma) {
                return smb2_rdma_readv(smb2, iov, iovcnt);
        }
#endif
        rc = readv(smb2->fd, (struct iovec*) iov, iovcnt);
        return rc;
}

static int
smb2_read_from_socket(struct smb2_context *smb2)
{
        int count;

        while(1) {
                /* A callback closed the connection: whoever did set the
                 * error, do not replace it with that of a read on a closed
                 * socket.
                 */
                if (!SMB2_VALID_SOCKET(smb2->fd)) {
                        return -1;
                }
                /* initialize the input vectors to the spl and the header
                 * which are both static data in the smb2 context.
                 * additional vectors will be added when we can map this to
                 * the corresponding pdu.
                 */
                if (smb2->in.num_done == 0) {
                        smb2->recv_state = SMB2_RECV_SPL;
                        smb2->spl = 0;

                        smb2_free_iovector(smb2, &smb2->in);
                        if (smb2_add_iovector(smb2, &smb2->in, (uint8_t *)&smb2->spl,
                                          SMB2_SPL_SIZE, NULL) == NULL) {
                                smb2_set_error(smb2, "Too many I/O vectors when adding SPL");
                                return -1;
                        }
                }

                count = smb2_read_data(smb2, smb2_readv_from_socket);
                if (count == -EAGAIN) {
                        return 0;
                }
                if (count) {
                        return count;
                }
        }
}

static ssize_t smb2_readv_from_buf(struct smb2_context *smb2,
                                   const struct iovec *iov, int iovcnt)
{
        size_t i, len;
        ssize_t count = 0;

        for (i=0;(int)i<iovcnt;i++){
                len = iov[i].iov_len;
                if (len > smb2->enc_len - smb2->enc_pos) {
                        len = smb2->enc_len - smb2->enc_pos;
                }
                memcpy(iov[i].iov_base, &smb2->enc[smb2->enc_pos], len);
                smb2->enc_pos += (int)len;
                count += len;
        }
        return count;
}

int
smb2_read_from_buf(struct smb2_context *smb2)
{
        return smb2_read_data(smb2, smb2_readv_from_buf);
}

static void
smb2_close_connecting_fd(struct smb2_context *smb2, t_socket fd)
{
        size_t i;

        close(fd);
        /* Remove the fd from the connecting_fds array */
        for (i = 0; i < smb2->connecting_fds_count; ++i) {
                if (fd == smb2->connecting_fds[i]) {
                        memmove(&smb2->connecting_fds[i],
                                &smb2->connecting_fds[i + 1],
                                (smb2->connecting_fds_count - i - 1)
                                * sizeof(smb2->connecting_fds[0]));
                        smb2->connecting_fds_count--;
                        return;
                }
        }
}

int
smb2_service_fd(struct smb2_context *smb2, t_socket fd, int revents)
{
        int ret = 0;

        if (!SMB2_VALID_SOCKET(fd)) {
                /* Connect to a new addr in parallel */
                if (smb2->next_addrinfo != NULL) {
                    int err = smb2_connect_async_next_addr(smb2,
                                                           smb2->next_addrinfo);
                    return err == 0 ? 0 : -1;
                }
                goto out;
        } else if (fd != smb2->fd) {
                int fd_found = 0;
                size_t i;
                for (i = 0; i < smb2->connecting_fds_count; ++i) {
                        if (fd == smb2->connecting_fds[i])
                        {
                                fd_found = 1;
                                break;
                        }
                }
                if (fd_found == 0) {
                        /* Not an error, this can happen if more than one
                         * connecting fds had POLLOUT events. In that case,
                         * only the first one is connected and all other FDs
                         * are dropped. */
                        return 0;
                }
        }

#ifdef HAVE_LIBQUIC
        if (smb2->quic_hs != NULL) {
                if (revents & (POLLERR | POLLHUP)) {
                        /* the peer did not answer within the idle
                         * timeout or closed the connection */
                        smb2_set_error(smb2, "QUIC handshake failed, "
                                       "no QUIC server listening?");
                        smb2_quic_reset(smb2);
                        ret = -1;
                } else {
                        ret = smb2_quic_handshake_service(smb2);
                }
                if (ret < 0) {
                        if (smb2->connect_cb) {
                                smb2->connect_cb(smb2, EIO, NULL,
                                                 smb2->connect_data);
                                smb2->connect_cb = NULL;
                        }
                        goto out;
                }
                smb2_change_events(smb2, smb2->fd, smb2_which_events(smb2));
                if (ret == 1) {
                        ret = 0;
                        if (smb2->connect_cb) {
                                smb2->connect_cb(smb2, 0, NULL,
                                                 smb2->connect_data);
                                smb2->connect_cb = NULL;
                        }
                }
                goto out;
        }
#endif

#ifdef HAVE_LIBRDMACM
        if (smb2->rdma) {
                int was_connected = smb2_rdma_connected(smb2);

                ret = smb2_rdma_service(smb2);
                if (ret < 0) {
                        if (smb2->connect_cb) {
                                smb2->connect_cb(smb2, EIO, NULL,
                                                 smb2->connect_data);
                                smb2->connect_cb = NULL;
                        }
                        goto out;
                }
                if (ret == 1) {
                        ret = 0;
                        if (smb2->connect_cb) {
                                smb2->connect_cb(smb2, 0, NULL,
                                                 smb2->connect_data);
                                smb2->connect_cb = NULL;
                        }
                }
                if (!was_connected || !smb2_rdma_connected(smb2)) {
                        goto out;
                }
                if (smb2_read_from_socket(smb2) != 0) {
                        ret = -1;
                        goto out;
                }
                if (smb2->outqueue != NULL &&
                    smb2_write_to_socket(smb2) != 0) {
                        ret = -1;
                        goto out;
                }
                /* grant the credits for what we just consumed */
                if (smb2_rdma_flush_output(smb2) < 0) {
                        ret = -1;
                }
                goto out;
        }
#endif

        if (revents & POLLERR) {
                int err = 0;
                socklen_t err_size = sizeof(err);

                /* Replies that arrived before the error, as for POLLHUP */
                if (revents & POLLIN && SMB2_VALID_SOCKET(smb2->fd)) {
                        if (smb2_read_from_socket(smb2) != 0) {
                                ret = -1;
                                goto out;
                        }
                }
                if (!SMB2_VALID_SOCKET(smb2->fd) && smb2->next_addrinfo != NULL) {
                        /* Connecting fd failed, try to connect to the next addr */
                        smb2_close_connecting_fd(smb2, fd);

                        err = smb2_connect_async_next_addr(smb2, smb2->next_addrinfo);
                        /* error already set by connect_async_ai() */
                        if (err == 0) {
                                return 0;
                        }
                } else if (getsockopt(fd, SOL_SOCKET, SO_ERROR, (char *)&err, &err_size) != 0 || err != 0) {
                        if (err == 0) {
                                err = errno;
                        }
                        smb2_set_error(smb2, "smb2_service: socket error "
                                        "%s(%d).",
                                        strerror(err), err);
                } else {
                        smb2_set_error(smb2, "smb2_service: POLLERR, "
                                        "Unknown socket error.");
                }

                if (smb2->connect_cb) {
                        smb2->connect_cb(smb2, err, NULL, smb2->connect_data);
                        smb2->connect_cb = NULL;
                }
                ret = -1;
                goto out;
        }
        if (revents & POLLHUP) {
                /*
                 * macOS reports a refused non-blocking connect as POLLHUP
                 * without POLLERR/POLLOUT. Complete a pending connect with
                 * the real socket error, like the POLLERR branch —
                 * including trying the next resolved address — instead of
                 * leaving it for context teardown, which can only report
                 * a generic cancellation.
                 */
                if (smb2->connect_cb) {
                        int err = 0;
                        socklen_t err_size = sizeof(err);

                        if (getsockopt(fd, SOL_SOCKET, SO_ERROR,
                                       (char *)&err, &err_size) != 0 && err == 0) {
                                err = errno;
                        }
                        if (err != 0) {
                                if (!SMB2_VALID_SOCKET(smb2->fd) &&
                                    smb2->next_addrinfo != NULL) {
                                        smb2_close_connecting_fd(smb2, fd);
                                        err = smb2_connect_async_next_addr(
                                                smb2, smb2->next_addrinfo);
                                        if (err == 0) {
                                                return 0;
                                        }
                                }
                                smb2_set_error(smb2, "smb2_service: socket error "
                                                "%s(%d).",
                                                strerror(err), err);
                                smb2->connect_cb(smb2, err, NULL,
                                                 smb2->connect_data);
                                smb2->connect_cb = NULL;
                                ret = -1;
                                goto out;
                        }
                }
                /*
                 * POLLIN may be set together with POLLHUP when a final
                 * reply is still sitting in the socket buffer: process it
                 * first so already-delivered replies complete their
                 * callers before the failure is reported.
                 */
                if (revents & POLLIN && SMB2_VALID_SOCKET(smb2->fd)) {
                        if (smb2_read_from_socket(smb2) != 0) {
                                ret = -1;
                                goto out;
                        }
                }
                smb2_set_error(smb2, "smb2_service: POLLHUP, "
                                "socket error.");
                ret = -1;
                goto out;
        }

        if (!SMB2_VALID_SOCKET(smb2->fd) && revents & POLLOUT) {
                int err = 0;
                socklen_t err_size = sizeof(err);

                if (getsockopt(fd, SOL_SOCKET, SO_ERROR, (char *)&err, &err_size) != 0 || err != 0) {
                        if (err == 0) {
                                err = errno;
                        }
                        if (smb2->next_addrinfo != NULL) {
                                /* Connecting fd failed, try to connect to the next addr */
                                smb2_close_connecting_fd(smb2, fd);

                                err = smb2_connect_async_next_addr(smb2, smb2->next_addrinfo);
                                /* error already set by connect_async_ai() */
                                if (err == 0) {
                                        return 0;
                                }
                        } else {
                                smb2_set_error(smb2, "smb2_service: socket error "
                                                "%s(%d) while connecting.",
                                                strerror(err), err);
                        }

                        if (smb2->connect_cb) {
                                smb2->connect_cb(smb2, err,
                                                 NULL, smb2->connect_data);
                                smb2->connect_cb = NULL;
                        }
                        ret = -1;
                        goto out;
                }
                smb2->fd = fd;

                smb2_close_connecting_fds(smb2);

                smb2_change_events(smb2, smb2->fd, smb2_which_events(smb2));
                if (smb2->connect_cb) {
                        smb2->connect_cb(smb2, 0, NULL,        smb2->connect_data);
                        smb2->connect_cb = NULL;
                }
                goto out;
        }

        if (revents & POLLIN) {
                if (smb2_read_from_socket(smb2) != 0) {
                        ret = -1;
                        goto out;
                }
        }

        if (revents & POLLOUT &&
            (smb2->outqueue != NULL || smb2->send_broken)) {
                if (smb2_write_to_socket(smb2) != 0) {
                        ret = -1;
                        goto out;
                }
        }

  out:
        if (smb2->timeout) {
                smb2_timeout_pdus(smb2);
        }
        return ret;
}

int
smb2_service(struct smb2_context *smb2, int revents)
{
        if (smb2->connecting_fds_count > 0) {
                return smb2_service_fd(smb2, smb2->connecting_fds[0], revents);
        } else {
                return smb2_service_fd(smb2, smb2->fd, revents);
        }
}

static void
set_nonblocking(t_socket fd)
{
#if defined(WIN32) || defined(_XBOX)
        unsigned long opt = 1;
        ioctlsocket(fd, FIONBIO, &opt);
#elif (defined(__AMIGA__) || defined(__AROS__)) && !defined(__amigaos4__) && !defined(__amigaos3__)
        unsigned long opt = 0;
        IoctlSocket(fd, FIONBIO, (char *)&opt);
#elif defined(__PS2__) && defined(_EE)
        /* fcntl(F_SETFL, O_NONBLOCK) leaves a socket blocking here, and the
         * EE has no ioctl(): the call ps2sdk's glue does have takes FIONBIO */
        int one = 1;
        _ps2sdk_ioctl(fd, FIONBIO, &one);
#elif defined(__wii__) || defined(__gamecube__)
        /* net_fcntl(F_SETFL, O_NONBLOCK) is a dead end on this platform:
         * IOS's SO_FCNTL only recognises its own internal IOS_O_NONBLOCK
         * bit (0x04) - the flags word goes straight through to IOS with
         * no translation of this toolchain's real O_NONBLOCK (0x4000),
         * so the call "succeeds" (ret=0) without the socket ever actually
         * becoming non-blocking. net_ioctl(FIONBIO) does the correct
         * translation internally, so use that instead of building the
         * F_SETFL flags word ourselves. FIONBIO has to be libogc's own
         * definition from <network.h> (see the <sys/ioctl.h> note above),
         * otherwise net_ioctl() fails with EINVAL and the socket silently
         * stays blocking. */
        int one = 1;
        net_ioctl(fd, FIONBIO, &one);
#else
        unsigned v;
        v = fcntl(fd, F_GETFL, 0);
        fcntl(fd, F_SETFL, v | O_NONBLOCK);
#endif
}

static void
set_nosigpipe(t_socket fd _U_)
{
#ifdef SO_NOSIGPIPE
        int const yes = 1;

        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, (const void*)&yes, sizeof yes);
#endif
}

static int
set_tcp_sockopt(t_socket sockfd, int optname, int value)
{
        int level;
#if !defined(SOL_TCP)
        struct protoent *buf;
        if ((buf = getprotobyname("tcp")) != NULL) {
                level = buf->p_proto;
        } else {
                return -1;
        }
#else
        level = SOL_TCP;
#endif

        return setsockopt(sockfd, level, optname, (char *)&value, sizeof(value));
}

static int
connect_async_ai(struct smb2_context *smb2, const struct addrinfo *ai,
                 t_socket *fd_out)
{
        int family;
        t_socket fd;
        socklen_t socksize;
        struct sockaddr_storage ss;
#if 0 == CONFIGURE_OPTION_TCP_LINGER
        int const yes = 1;
        struct linger const lin = { 1, 0 };   /*  if l_linger is zero, sends RST after FIN */
#endif
#ifdef _XBOX
        BOOL bBroadcast = TRUE;
#endif
        memset(&ss, 0, sizeof(ss));
        switch (ai->ai_family) {
        case AF_INET:
                socksize = sizeof(struct sockaddr_in);
                memcpy(&ss, ai->ai_addr, socksize);
#ifdef HAVE_SOCK_SIN_LEN
                ((struct sockaddr_in *)&ss)->sin_len = socksize;
#endif
                break;
#ifdef AF_INET6
        case AF_INET6:
#if !defined(PICO_PLATFORM) || defined(LWIP_INETV6)
                socksize = sizeof(struct sockaddr_in6);
                memcpy(&ss, ai->ai_addr, socksize);
#ifdef HAVE_SOCK_SIN_LEN
                ((struct sockaddr_in6 *)&ss)->sin6_len = socksize;
#endif
#endif
                break;
#endif
        default:
                smb2_set_error(smb2, "Unknown address family :%d. "
                                "Only IPv4/IPv6 supported so far.",
                                ai->ai_family);
                return -EINVAL;

        }
        family = ai->ai_family;

#ifdef HAVE_LIBQUIC
        if (smb2->quic) {
                fd = socket(family, SOCK_STREAM, IPPROTO_QUIC);
                if (!SMB2_VALID_SOCKET(fd)) {
                        smb2_set_error(smb2, "Failed to open QUIC socket, "
                                       "is the quic kernel module loaded? "
                                       "Errno:%s(%d).", strerror(errno), errno);
                        return -EIO;
                }
        } else
#endif
        fd = socket(family, SOCK_STREAM, 0);
        if (!SMB2_VALID_SOCKET(fd)) {
                smb2_set_error(smb2, "Failed to open smb2 socket. "
                               "Errno:%s(%d).", strerror(errno), errno);
                return -EIO;
        }

#ifdef _XBOX
        if(setsockopt(fd, SOL_SOCKET, 0x5801, (PCSTR)&bBroadcast, sizeof(BOOL) ) != 0 )
        {
#if 0
                return 0;
#endif
        }
        if(setsockopt(fd, SOL_SOCKET, 0x5802, (PCSTR)&bBroadcast, sizeof(BOOL)) != 0)
        {
#if 0
                return 0;
#endif
        }
#endif

        set_nonblocking(fd);
        set_nosigpipe(fd);
#ifdef HAVE_LIBQUIC
        if (!smb2->quic)
#endif
        set_tcp_sockopt(fd, TCP_NODELAY, 1);
#if 0 == CONFIGURE_OPTION_TCP_LINGER
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, (const void*)&yes, sizeof yes);
        setsockopt(fd, SOL_SOCKET, SO_LINGER, (const void*)&lin, sizeof lin);
#endif

        if (connect(fd, (struct sockaddr *)&ss, socksize) != 0
#if defined(_WIN32) || defined(_MSC_VER)
                  && WSAGetLastError() != WSAEWOULDBLOCK) {
#else
                  && errno != EINPROGRESS) {
#endif
                smb2_set_error(smb2, "Connect failed with errno : "
                        "%s(%d)", strerror(errno), errno);
                close(fd);
                return -EIO;
        }

        *fd_out = fd;
        return 0;
}

static int
smb2_connect_async_next_addr(struct smb2_context *smb2, const struct addrinfo *base)
{
        int err = -1;
        const struct addrinfo *ai;
        for (ai = base; ai != NULL; ai = ai->ai_next) {
                t_socket fd;
#ifdef HAVE_LIBRDMACM
                if (smb2->rdma) {
                        /* rdma_cm resolves and connects on its own
                         * channel, connect_cb is called once the SMBD
                         * negotiate has completed. */
                        err = smb2_rdma_connect(smb2, ai);
                        if (err == 0) {
                                smb2_set_error(smb2, "");
                                smb2_close_connecting_fds(smb2);
                                return 0;
                        }
                        continue;
                }
#endif
                err = connect_async_ai(smb2, ai, &fd);

                if (err == 0) {
                        /* clear the error that could be set by a previous ai
                         * connection */
                        smb2_set_error(smb2, "");
                        smb2->connecting_fds[smb2->connecting_fds_count++] = fd;
                        if (smb2->change_fd) {
                                smb2->change_fd(smb2, fd, SMB2_ADD_FD);
                                smb2_change_events(smb2, fd, POLLOUT);
                        }
#ifdef HAVE_LIBQUIC
                        if (smb2->quic) {
                                /* connect() on a QUIC socket only sets the
                                 * peer address, the socket does not become
                                 * writable until the handshake is done. So
                                 * use this address and start the handshake
                                 * now, connect_cb is called when it has
                                 * completed. */
                                smb2->fd = fd;
                                smb2_close_connecting_fds(smb2);
                                if (smb2_quic_handshake_start(smb2) < 0) {
                                        if (smb2->change_fd) {
                                                smb2->change_fd(smb2, fd,
                                                                SMB2_DEL_FD);
                                        }
                                        close(fd);
                                        smb2->fd = SMB2_INVALID_SOCKET;
                                        return -EIO;
                                }
                                smb2_change_events(smb2, fd,
                                                   smb2_which_events(smb2));
                                return 0;
                        }
#endif

                        smb2->next_addrinfo = ai->ai_next;
                        break;
                }
        }

        return err;
}

/* Copied from FFmpeg: libavformat/network.c */
static void interleave_addrinfo(struct addrinfo *base)
{
        struct addrinfo **next = &base->ai_next;
        while (*next) {
                struct addrinfo *cur = *next;
                /* Iterate forward until we find an entry of a different family. */
                if (cur->ai_family == base->ai_family) {
                        next = &cur->ai_next;
                        continue;
                }
                if (cur == base->ai_next) {
                        /*
                        ** If the first one following base is of a different family, just
                        ** move base forward one step and continue.
                        */
                        base = cur;
                        next = &base->ai_next;
                        continue;
                }
                /* Unchain cur from the rest of the list from its current spot. */
                *next = cur->ai_next;
                /* Hook in cur directly after base. */
                cur->ai_next = base->ai_next;
                base->ai_next = cur;
                /*
                ** Restart with a new base. We know that before moving the cur element,
                ** everything between the previous base and cur had the same family,
                ** different from cur->ai_family. Therefore, we can keep next pointing
                ** where it was, and continue from there with base at the one after
                ** cur.
                */
                base = cur->ai_next;
        }
}

int
smb2_connect_async(struct smb2_context *smb2, const char *server,
                   smb2_command_cb cb, void *private_data)
{
        char *addr, *host, *port;
        int err;
        size_t addr_count = 0;
        const struct addrinfo *ai;

        if (SMB2_VALID_SOCKET(smb2->fd)) {
                smb2_set_error(smb2, "Trying to connect but already "
                               "connected.");
                return -EINVAL;
        }
#ifdef HAVE_LIBRDMACM
        /* SMB2 over RDMA needs dialect 3.0 or later */
        if (smb2->rdma &&
            (smb2->version == SMB2_VERSION_ANY2 ||
             smb2->version == SMB2_VERSION_0202 ||
             smb2->version == SMB2_VERSION_0210)) {
                smb2_set_error(smb2, "rdma: SMB Direct needs SMB 3.0 or "
                               "later, it can not be used with vers=2.x");
                return -EINVAL;
        }
#endif

        addr = strdup(server);
        if (addr == NULL) {
                smb2_set_error(smb2, "Out-of-memory: "
                               "Failed to strdup server address.");
                return -ENOMEM;
        }
        host = addr;
        port = host;

        /* ipv6 in [...] form ? */
        if (host[0] == '[') {
                char *str;

                host++;
                str = strchr(host, ']');
                if (str == NULL) {
                        free(addr);
                        smb2_set_error(smb2, "Invalid address:%s  "
                                "Missing ']' in IPv6 address", server);
                        return -EINVAL;
                }
                *str = 0;
                port = str + 1;
        }

        port = strchr(port, ':');
        if (port != NULL) {
                *port++ = 0;
        } else {
                port = (char*)"445";
#ifdef HAVE_LIBQUIC
                if (smb2->quic) {
                        port = (char*)"443";
                }
#endif
        }

        /* What a connect that failed has left */
        smb2_close_connecting_fds(smb2);

        /* is it a hostname ? */
        err = getaddrinfo(host, port, NULL, &smb2->addrinfos);
        if (err != 0) {
                free(addr);
#if defined(_WINDOWS) || defined(__MINGW32__) || defined(_XBOX)
                if (err == WSANOTINITIALISED)
                {
                        smb2_set_error(smb2, "Winsock was not initialized. "
                                "Please call WSAStartup().");
                        return -WSANOTINITIALISED;
                }
                else
#endif
                {
                        smb2_set_error(smb2, "Invalid address:%s  "
                                "Can not resolve into IPv4/v6.", server);
                }
                switch (err) {
                    case EAI_AGAIN:
                        return -EAGAIN;
                    case EAI_NONAME:
#ifdef EAI_NODATA
#if EAI_NODATA != EAI_NONAME /* Equal in MSVC */
                    case EAI_NODATA:
#endif
#endif
                    case EAI_SERVICE:
                    case EAI_FAIL:
#ifdef EAI_ADDRFAMILY /* Not available in MSVC */
                    case EAI_ADDRFAMILY:
#endif
                        return -EIO;
                    case EAI_MEMORY:
                        return -ENOMEM;
#ifdef EAI_SYSTEM /* Not available in MSVC */
                    case EAI_SYSTEM:
                        return -errno;
#endif
                    default:
                        return -EINVAL;
                }
        }
        free(addr);

        interleave_addrinfo(smb2->addrinfos);

        /* Allocate connecting fds array */
        for (ai = smb2->addrinfos; ai != NULL; ai = ai->ai_next)
                addr_count++;
        smb2->connecting_fds = malloc(sizeof(t_socket) * addr_count);
        if (smb2->connecting_fds == NULL) {
                freeaddrinfo(smb2->addrinfos);
                smb2->addrinfos = NULL;
                return -ENOMEM;
        }

        err = smb2_connect_async_next_addr(smb2, smb2->addrinfos);

        if (err == 0) {
                smb2->connect_cb   = cb;
                smb2->connect_data = private_data;
        } else {
                free(smb2->connecting_fds);
                smb2->connecting_fds = NULL;
                freeaddrinfo(smb2->addrinfos);
                smb2->addrinfos = NULL;
                smb2->next_addrinfo = NULL;
        }

        return err;
}

int
smb2_bind_and_listen(const uint16_t port, const int max_connections, int *out_fd)
{
        t_socket fd;
        socklen_t socksize;
        struct sockaddr_in serv_addr;
#if defined(SO_REUSEADDR) && !defined(_WIN32) && !defined(_MSC_VER)
        int yes = 1;
#endif

             *out_fd = -1;

        fd = socket(AF_INET, SOCK_STREAM, 0);
        if (!SMB2_VALID_SOCKET(fd)) {
                return -EIO;
        }

        set_nonblocking(fd);
        set_nosigpipe(fd);
        set_tcp_sockopt(fd, TCP_NODELAY, 1);

#if defined(SO_REUSEADDR) && !defined(_WIN32) && !defined(_MSC_VER)
        /*
         * Allow binding while an old socket for this port is still sitting
         * in TIME_WAIT, otherwise stopping and restarting the server fails
         * with EADDRINUSE.
         *
         * Not done on windows, where SO_REUSEADDR lets an unrelated
         * process take over a port we are already listening on.
         */
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR,
                   &yes, sizeof(yes));
#endif

        memset(&serv_addr, 0, sizeof(serv_addr));
        serv_addr.sin_port = htons(port);
        serv_addr.sin_family = AF_INET;
        serv_addr.sin_addr.s_addr = INADDR_ANY;
        socksize = sizeof(serv_addr);

        if (bind(fd, (struct sockaddr *)&serv_addr, socksize) != 0
#if defined(_WIN32) || defined(_MSC_VER)
                  && WSAGetLastError() != WSAEWOULDBLOCK) {
#else
                  && errno != EINPROGRESS) {
#endif
                close(fd);
                return -EIO;
        }

        if (listen(fd, max_connections) != 0) {
                close(fd);
                return -EIO;
        }

        *out_fd = (int)fd;
        return 0;
}

int smb2_accept_connection_async(const int fd, const int to_msec, smb2_accepted_cb cb, void *cb_data)
{
        int err = -1;
        struct sockaddr_in client_addr;
        socklen_t socklen;
        t_socket clientfd;
        struct pollfd pfd;
#if 0 == CONFIGURE_OPTION_TCP_LINGER
        int const yes = 1;
        struct linger const lin = { 1, 0 };   /*  if l_linger is zero, sends RST after FIN */
#endif

        if (!SMB2_VALID_SOCKET(fd)) {
                return -EINVAL;
        }

        memset(&pfd, 0, sizeof(struct pollfd));
        pfd.fd = fd;
        pfd.events = POLLIN;

        err = poll(&pfd, 1, to_msec);
        if (err > 0) {
                socklen = sizeof(client_addr);
                clientfd = accept(fd, (struct sockaddr *)&client_addr, &socklen);

#if defined(FD_SETSIZE) && !defined(_WIN32) && !defined(_XBOX)
                if (clientfd >= FD_SETSIZE) {
                        close(clientfd);
                        return 0;
                }
                if (clientfd < 0 &&
                    (errno == EMFILE || errno == ENFILE || errno == ENOBUFS ||
                     errno == ENOMEM || errno == ECONNABORTED ||
                     errno == EINTR || errno == EAGAIN ||
                     errno == EWOULDBLOCK)) {
                        return 0;
                }
#endif
                if (SMB2_VALID_SOCKET(clientfd)) {
                        set_nonblocking(clientfd);
                        set_nosigpipe(clientfd);
                        set_tcp_sockopt(clientfd, TCP_NODELAY, 1);
#if 0 == CONFIGURE_OPTION_TCP_LINGER
                        setsockopt(clientfd, SOL_SOCKET, SO_REUSEADDR, (const void*)&yes, sizeof yes);
                        setsockopt(clientfd, SOL_SOCKET, SO_LINGER, (const void*)&lin, sizeof lin);
#endif
                        err = cb(clientfd, cb_data);
                }
                else {
                        err = -EIO;
                }
        }

        return err;
}

void smb2_change_events(struct smb2_context *smb2, t_socket fd, int events)
{
        if (smb2->events == events) {
                return;
        }

        if (smb2->change_events) {
                smb2->change_events(smb2, fd, events);
                smb2->events = events;
        }
}
