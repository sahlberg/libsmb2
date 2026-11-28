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

#ifdef HAVE_TIME_H
#include <time.h>
#endif

#ifdef HAVE_SYS_TIME_H
#include <sys/time.h>
#endif

#include <stdio.h>

#include <errno.h>

#include "compat.h"

#include "smb2.h"
#include "libsmb2.h"
#include "libsmb2-private.h"

static int
smb2_encode_preauth_context(struct smb2_context *smb2, struct smb2_pdu *pdu)
{
        uint8_t *buf;
        int len, i, data_len;
        struct smb2_iovec *iov;

        /* Preauth integrity capability */
        data_len = 38;
        len = 8 + PAD_TO_64BIT(38);
        buf = malloc(len);
        if (buf == NULL) {
                smb2_set_error(smb2, "Failed to allocate preauth context");
                return -1;
        }
        memset(buf, 0, len);

        iov = smb2_add_iovector(smb2, &pdu->out, buf, len, free);
        if (iov == NULL) {
                return -1;
        }
        smb2_set_uint16(iov, 0, SMB2_PREAUTH_INTEGRITY_CAP);
        smb2_set_uint16(iov, 2, data_len);
        smb2_set_uint16(iov, 8, 1);
        smb2_set_uint16(iov, 10, 32);
        smb2_set_uint16(iov, 12, SMB2_HASH_SHA_512);

        for (i = 0; i < SMB2_SALT_SIZE; i++) {
                smb2_set_uint8(iov, 14 + i, smb2->salt[i]);
        }
        return 0;
}

/* A negotiate context of a count and a list of 16 bit ids */
static int
smb2_encode_ids_context(struct smb2_context *smb2, struct smb2_pdu *pdu,
                        uint16_t type, const uint16_t *ids, int n,
                        int data_len)
{
        uint8_t *buf;
        int len, i;
        struct smb2_iovec *iov;

        len = PAD_TO_64BIT(8 + data_len);
        buf = calloc(1, len);
        if (buf == NULL) {
                smb2_set_error(smb2, "Failed to allocate negotiate context");
                return -1;
        }

        iov = smb2_add_iovector(smb2, &pdu->out, buf, len, free);
        if (iov == NULL) {
                return -1;
        }
        smb2_set_uint16(iov, 0, type);
        smb2_set_uint16(iov, 2, data_len);
        smb2_set_uint16(iov, 8, n);
        for (i = 0; i < n; i++) {
                smb2_set_uint16(iov, 10 + 2 * i, ids[i]);
        }

        return 0;
}

static int
smb2_encode_encryption_context(struct smb2_context *smb2, struct smb2_pdu *pdu, int reply)
{
        int n = 0;
        uint16_t ciphers[3];

        if (reply) {
                /* the one we chose, 0 if we have none in common */
                ciphers[n++] = smb2->cypher;
        } else {
#ifdef HAVE_OPENSSL
                ciphers[n++] = SMB2_ENCRYPTION_AES_256_GCM;
                ciphers[n++] = SMB2_ENCRYPTION_AES_128_GCM;
#endif
                ciphers[n++] = SMB2_ENCRYPTION_AES_128_CCM;
        }

        /* Its DataLength counts the padding, as it always has */
        return smb2_encode_ids_context(smb2, pdu, SMB2_ENCRYPTION_CAP,
                                       ciphers, n, PAD_TO_64BIT(2 + 2 * n));
}

#ifdef HAVE_OPENSSL
/* AES-GMAC first, then AES-CMAC: MS-SMB2 2.2.3.1.7 */
static int
smb2_encode_signing_context(struct smb2_context *smb2, struct smb2_pdu *pdu)
{
        static const uint16_t algorithms[] = {
                SMB2_SIGNING_AES_GMAC, SMB2_SIGNING_AES_CMAC,
        };

        return smb2_encode_ids_context(smb2, pdu, SMB2_SIGNING_CAP,
                                       algorithms, 2, 2 + 2 * 2);
}
#endif

static int
smb2_encode_negotiate_request(struct smb2_context *smb2,
                              struct smb2_pdu *pdu,
                              struct smb2_negotiate_request *req)
{
        uint8_t *buf;
        int i, len;
        struct smb2_iovec *iov;

        /* req->dialects only has room for SMB2_NEGOTIATE_MAX_DIALECTS
         * entries, so a larger count would read past the end of it below.
         */
        if (req->dialect_count > SMB2_NEGOTIATE_MAX_DIALECTS) {
                smb2_set_error(smb2, "Too many dialects (%d) in negotiate "
                               "request, max is %d", req->dialect_count,
                               SMB2_NEGOTIATE_MAX_DIALECTS);
                return -1;
        }

        len = SMB2_NEGOTIATE_REQUEST_SIZE +
                req->dialect_count * sizeof(uint16_t);
        len = PAD_TO_32BIT(len);
        if (smb2->version == SMB2_VERSION_ANY ||
            smb2->version == SMB2_VERSION_ANY3 ||
            smb2->version == SMB2_VERSION_0311) {
                /* Negotiate contexts are aligned at 64bit boundaries */
                if (len & 0x04) {
                        len += 4;
                }
        }
        buf = calloc(len, sizeof(uint8_t));
        if (buf == NULL) {
                smb2_set_error(smb2, "Failed to allocate negotiate buffer");
                return -1;
        }

        iov = smb2_add_iovector(smb2, &pdu->out, buf, len, free);
        if (iov == NULL) {
                smb2_set_error(smb2, "Failed to add iovector for negotiate request");
                return -1;
        }

        if (smb2->version == SMB2_VERSION_ANY ||
            smb2->version == SMB2_VERSION_ANY3 ||
            smb2->version == SMB2_VERSION_0311) {
                req->negotiate_context_offset = len + SMB2_HEADER_SIZE;

                if (smb2_encode_preauth_context(smb2, pdu)) {
                        return -1;
                }
                req->negotiate_context_count++;

                if (req->capabilities & SMB2_GLOBAL_CAP_ENCRYPTION) {
                        if (smb2_encode_encryption_context(smb2, pdu, 0)) {
                                return -1;
                        }
                        req->negotiate_context_count++;
                }

                smb2->signing_algorithm = 0;
#ifdef HAVE_OPENSSL
                if (smb2_encode_signing_context(smb2, pdu)) {
                        return -1;
                }
                req->negotiate_context_count++;
#endif
        }

        smb2_set_uint16(iov, 0, SMB2_NEGOTIATE_REQUEST_SIZE);
        smb2_set_uint16(iov, 2, req->dialect_count);
        smb2_set_uint16(iov, 4, req->security_mode);
        smb2_set_uint32(iov, 8, req->capabilities);
        memcpy(iov->buf + 12, req->client_guid, SMB2_GUID_SIZE);
        smb2_set_uint32(iov, 28, req->negotiate_context_offset);
        smb2_set_uint16(iov, 32, req->negotiate_context_count);
        for (i = 0; i < req->dialect_count; i++) {
                smb2_set_uint16(iov, 36 + i * sizeof(uint16_t),
                                req->dialects[i]);
        }

        /* Remember what we offered so that smb2_process_negotiate_fixed()
         * can verify the server picked one of these and did not downgrade
         * us to a dialect we never asked for.
         */
        smb2->offered_dialect_count = req->dialect_count;
        for (i = 0; i < req->dialect_count; i++) {
                smb2->offered_dialects[i] = req->dialects[i];
        }

        return 0;
}

struct smb2_pdu *
smb2_cmd_negotiate_async(struct smb2_context *smb2,
                         struct smb2_negotiate_request *req,
                         smb2_command_cb cb, void *cb_data)
{
        struct smb2_pdu *pdu;

        pdu = smb2_allocate_pdu(smb2, SMB2_NEGOTIATE, cb, cb_data);
        if (pdu == NULL) {
                return NULL;
        }

        if (smb2_encode_negotiate_request(smb2, pdu, req)) {
                smb2_free_pdu(smb2, pdu);
                return NULL;
        }

        if (smb2_pad_to_64bit(smb2, &pdu->out) != 0) {
                smb2_free_pdu(smb2, pdu);
                return NULL;
        }

        return pdu;
}

static int
smb2_encode_negotiate_reply(struct smb2_context *smb2,
                              struct smb2_pdu *pdu,
                              struct smb2_negotiate_reply *rep)
{
        uint8_t *buf;
        int len, seclen = 0;
        struct smb2_iovec *iov;

        len = SMB2_NEGOTIATE_REPLY_SIZE & 0xfffe;
        len = PAD_TO_32BIT(len);
        if (smb2->dialect == SMB2_VERSION_ANY ||
            smb2->dialect == SMB2_VERSION_ANY3 ||
            smb2->dialect == SMB2_VERSION_0311) {
                /* Negotiate contexts are aligned at 64bit boundaries */
                if (len & 0x04) {
                        len += 4;
                }
        }
        buf = calloc(len, sizeof(uint8_t));
        if (buf == NULL) {
                smb2_set_error(smb2, "Failed to allocate negotiate reply buffer");
                return -1;
        }

        iov = smb2_add_iovector(smb2, &pdu->out, buf, len, free);
        if (iov == NULL) {
                smb2_set_error(smb2, "Failed to add iovector for negotiate reply");
                return -1;
        }

        if (rep->security_buffer_length) {
                /* The buffer has to be sized from the security buffer we are
                 * about to copy into it, not from the size of the fixed part
                 * of the reply.
                 */
                seclen = PAD_TO_64BIT(rep->security_buffer_length);
                /* Security buffer */
                buf = malloc(seclen);
                if (buf == NULL) {
                        smb2_set_error(smb2, "Failed to allocate secbuf");
                        return -1;
                }
                memcpy(buf, rep->security_buffer, rep->security_buffer_length);
                memset(buf + rep->security_buffer_length, 0, seclen - rep->security_buffer_length);
                if (smb2_add_iovector(smb2, &pdu->out,
                                        buf,
                                        seclen,
                                        free) == NULL) {
                        return -1;
                }
        }

        if (smb2->dialect == SMB2_VERSION_ANY ||
            smb2->dialect == SMB2_VERSION_ANY3 ||
            smb2->dialect == SMB2_VERSION_0311) {
                if (smb2_encode_preauth_context(smb2, pdu)) {
                        return -1;
                }
                rep->negotiate_context_count++;

                if (smb2->enc_cap_offered) {
                        if (smb2_encode_encryption_context(smb2, pdu, 1)) {
                                return -1;
                        }
                        rep->negotiate_context_count++;
                }
        }

        smb2_set_uint16(iov, 0, SMB2_NEGOTIATE_REPLY_SIZE);
        smb2_set_uint16(iov, 2, rep->security_mode);
        smb2_set_uint16(iov, 4, rep->dialect_revision);
        smb2_set_uint16(iov, 6, rep->negotiate_context_count);
        memcpy(iov->buf + 8, rep->server_guid, SMB2_GUID_SIZE);
        smb2_set_uint32(iov, 24, rep->capabilities);
        smb2_set_uint32(iov, 28, rep->max_transact_size);
        smb2_set_uint32(iov, 32, rep->max_read_size);
        smb2_set_uint32(iov, 36, rep->max_write_size);
        smb2_set_uint64(iov, 40, rep->system_time);
        smb2_set_uint64(iov, 48, rep->server_start_time);

        rep->security_buffer_offset = len + SMB2_HEADER_SIZE;
        smb2_set_uint16(iov, 56, rep->security_buffer_offset);
        smb2_set_uint16(iov, 58, rep->security_buffer_length);
        rep->negotiate_context_offset = len + seclen + SMB2_HEADER_SIZE;
        smb2_set_uint32(iov, 60, rep->negotiate_context_offset);

        return 0;
}

struct smb2_pdu *
smb2_cmd_negotiate_reply_async(struct smb2_context *smb2,
                         struct smb2_negotiate_reply *rep,
                         smb2_command_cb cb, void *cb_data)
{
        struct smb2_pdu *pdu;

        pdu = smb2_allocate_pdu(smb2, SMB2_NEGOTIATE, cb, cb_data);
        if (pdu == NULL) {
                return NULL;
        }

        if (smb2_encode_negotiate_reply(smb2, pdu, rep)) {
                smb2_free_pdu(smb2, pdu);
                return NULL;
        }

        if (smb2_pad_to_64bit(smb2, &pdu->out) != 0) {
                smb2_free_pdu(smb2, pdu);
                return NULL;
        }

        return pdu;
}

#define IOV_OFFSET_NEGOTIATE (rep->security_buffer_offset - SMB2_HEADER_SIZE - \
                    (SMB2_NEGOTIATE_REPLY_SIZE & 0xfffe))

static int
smb2_parse_encryption_context(struct smb2_context *smb2,
                              struct smb2_negotiate_reply *rep,
                              struct smb2_iovec *iov,
                              int offset, int len)
{
        uint16_t count;

        if (len < 4) {
                smb2_set_error(smb2, "Encryption context too short");
                return -1;
        }
        smb2_get_uint16(iov, offset, &count);
        smb2_get_uint16(iov, offset + 2, &rep->cypher);
        if (count != 1) {
                smb2_set_error(smb2, "Server selected %d ciphers", count);
                return -1;
        }
        switch (rep->cypher) {
        case 0: /* no common cipher */
        case SMB2_ENCRYPTION_AES_128_CCM:
#ifdef HAVE_OPENSSL
        case SMB2_ENCRYPTION_AES_128_GCM:
        case SMB2_ENCRYPTION_AES_256_GCM:
#endif
                return 0;
        }
        smb2_set_error(smb2, "Server selected cipher 0x%04x that we did not offer", rep->cypher);
        return -1;
}

#ifdef HAVE_OPENSSL
/* One context, one algorithm, one we offered: MS-SMB2 3.2.5.2 */
static int
smb2_parse_signing_context(struct smb2_context *smb2,
                           struct smb2_iovec *iov,
                           int offset, int len)
{
        uint16_t count, algorithm;

        if (smb2->signing_algorithm) {
                smb2_set_error(smb2, "More than one signing context");
                return -1;
        }
        if (len < 4) {
                smb2_set_error(smb2, "Signing context too short");
                return -1;
        }
        smb2_get_uint16(iov, offset, &count);
        smb2_get_uint16(iov, offset + 2, &algorithm);
        if (count != 1) {
                smb2_set_error(smb2, "Server selected %d signing "
                               "algorithms", count);
                return -1;
        }
        if (algorithm != SMB2_SIGNING_AES_CMAC &&
            algorithm != SMB2_SIGNING_AES_GMAC) {
                smb2_set_error(smb2, "Server selected signing algorithm "
                               "0x%04x that we did not offer", algorithm);
                return -1;
        }
        smb2->signing_algorithm = algorithm;
        return 0;
}
#endif

static int
smb2_parse_negotiate_contexts(struct smb2_context *smb2,
                              struct smb2_negotiate_reply *rep,
                              struct smb2_iovec *iov,
                              int offset, int count)
{
        uint16_t type, len;

        while (count--) {
                /* the 8 byte context header must be present, and the context
                 * data it describes must fit in what is left of the buffer
                 */
                if (offset < 0 || (size_t)offset + 8 > iov->len) {
                        smb2_set_error(smb2, "Bad offset in negotiate context");
                        return -1;
                }
                smb2_get_uint16(iov, offset, &type);
                smb2_get_uint16(iov, offset + 2, &len);
                if ((size_t)len > iov->len - offset - 8) {
                        smb2_set_error(smb2, "Bad len in negotiate context");
                        return -1;
                }

                switch (type) {
                case SMB2_PREAUTH_INTEGRITY_CAP:
                        break;
                case SMB2_ENCRYPTION_CAP:
                        if (smb2_parse_encryption_context(smb2, rep,
                                                          iov, offset + 8, len)) {
                                return -1;
                        }
                        break;
                case SMB2_SIGNING_CAP:
#ifdef HAVE_OPENSSL
                        if (smb2_parse_signing_context(smb2, iov,
                                                       offset + 8, len)) {
                                return -1;
                        }
                        break;
#endif
                case SMB2_COMPRESSION_CAP:
                case SMB2_NETNAME_NEGOTIATE_CONTEXT_ID:
                case SMB2_TRANSPORT_CAP:
                case SMB2_RDMA_TRANSFORM_CAP:
                        break;
                default:
                        smb2_set_error(smb2, "Unknown negotiate context "
                                       "type 0x%04x", type);
                        return -1;
                }
                offset += PAD_TO_64BIT(len + 8);
        }

        return 0;
}

int
smb2_process_negotiate_fixed(struct smb2_context *smb2,
                             struct smb2_pdu *pdu)
{
        struct smb2_negotiate_reply *rep;
        struct smb2_iovec *iov = &smb2->in.iov[smb2->in.niov - 1];
        uint16_t struct_size;

        smb2_get_uint16(iov, 0, &struct_size);
        if (struct_size != SMB2_NEGOTIATE_REPLY_SIZE ||
            (struct_size & 0xfffe) != iov->len) {
                smb2_set_error(smb2, "Unexpected size of Negotiate "
                               "reply. Expected %d, got %d",
                               SMB2_NEGOTIATE_REPLY_SIZE,
                               (int)iov->len);
                return -1;
        }

        rep = calloc(1, sizeof(*rep));
        if (rep == NULL) {
                smb2_set_error(smb2, "Failed to allocate negotiate reply");
                return -1;
        }

        pdu->payload = rep;

        smb2_get_uint16(iov, 2, &rep->security_mode);
        smb2_get_uint16(iov, 4, &rep->dialect_revision);

        /*
         * The dialect is what selects signing, encryption and preauth
         * integrity for the rest of the connection, so a server that is
         * allowed to answer with a dialect we never offered can silently
         * downgrade us out of all three. Only accept one of the dialects we
         * actually put in our negotiate request.
         */
        if (smb2->offered_dialect_count) {
                int d;

                for (d = 0; d < smb2->offered_dialect_count; d++) {
                        if (smb2->offered_dialects[d] ==
                            rep->dialect_revision) {
                                break;
                        }
                }
                if (d >= smb2->offered_dialect_count) {
                        smb2_set_error(smb2, "Server picked dialect 0x%04x "
                                       "which we did not offer",
                                       rep->dialect_revision);
                        pdu->payload = NULL;
                        free(rep);
                        return -1;
                }
        }

        memcpy(rep->server_guid, iov->buf + 8, SMB2_GUID_SIZE);
        memcpy(smb2->server_guid, iov->buf + 8, SMB2_GUID_SIZE);
        smb2_get_uint32(iov, 24, &rep->capabilities);
        smb2_get_uint32(iov, 28, &rep->max_transact_size);
        smb2_get_uint32(iov, 32, &rep->max_read_size);
        smb2_get_uint32(iov, 36, &rep->max_write_size);
        smb2_get_uint64(iov, 40, &rep->system_time);
        smb2_get_uint64(iov, 48, &rep->server_start_time);
        smb2_get_uint16(iov, 56, &rep->security_buffer_offset);
        smb2_get_uint16(iov, 58, &rep->security_buffer_length);

        if (rep->security_buffer_length &&
            ((uint32_t)rep->security_buffer_offset +
             rep->security_buffer_length > smb2->spl)) {
                smb2_set_error(smb2, "Security buffer extends beyond end of "
                               "PDU");
                pdu->payload = NULL;
                free(rep);
                return -1;
        }
        smb2_get_uint16(iov, 6, &rep->negotiate_context_count);
        smb2_get_uint32(iov, 60, &rep->negotiate_context_offset);

        if (rep->security_buffer_length == 0) {
                return 0;
        }
        if (rep->security_buffer_offset < SMB2_HEADER_SIZE +
            (SMB2_NEGOTIATE_REPLY_SIZE & 0xfffe)) {
                smb2_set_error(smb2, "Security buffer overlaps with "
                               "negotiate reply header");
                pdu->payload = NULL;
                free(rep);
                return -1;
        }

        /*
         * In SMB3.1.1 and later we have negotiate contexts at the end of the
         * blob but we can not compute how big they are from just
         * looking at the smb2 header of the fixed part of the negotiate reply
         * so just return all the remaining data as the variable size.
         * The contexts are technically where padding should be.
         */
        if (rep->dialect_revision >= SMB2_VERSION_0311) {
                return smb2->spl - SMB2_HEADER_SIZE -
                        (SMB2_NEGOTIATE_REPLY_SIZE & 0xfffe);
        } else {
                return IOV_OFFSET_NEGOTIATE + rep->security_buffer_length;
        }
}

int
smb2_process_negotiate_variable(struct smb2_context *smb2,
                                struct smb2_pdu *pdu)
{
        struct smb2_negotiate_reply *rep = pdu->payload;
        struct smb2_iovec *iov = &smb2->in.iov[smb2->in.niov - 1];
        int offset;

        rep->security_buffer = &iov->buf[IOV_OFFSET_NEGOTIATE];

        if (rep->dialect_revision < SMB2_VERSION_0311 ||
            !rep->negotiate_context_count) {
                return 0;
        }

        offset = rep->negotiate_context_offset - SMB2_HEADER_SIZE -
                (SMB2_NEGOTIATE_REPLY_SIZE & 0xfffe);

        if (offset < 0 || offset > (int)iov->len) {
                return -1;
        }

        if (smb2_parse_negotiate_contexts(smb2, rep, iov, offset,
                                          rep->negotiate_context_count)) {
                return -1;
        }

        return 0;
}

#define IOVREQ_OFFSET_NEGOTIATE (req->security_buffer_offset - SMB2_HEADER_SIZE - \
                    (SMB2_NEGOTIATE_REQUEST_SIZE & 0xfffe))

int
smb2_process_negotiate_request_fixed(struct smb2_context *smb2,
                               struct smb2_pdu *pdu)
{
        struct smb2_negotiate_request *req;
        struct smb2_iovec *iov = &smb2->in.iov[smb2->in.niov - 1];
        uint16_t struct_size;

        smb2_get_uint16(iov, 0, &struct_size);
        if (struct_size != SMB2_NEGOTIATE_REQUEST_SIZE ||
            (struct_size & 0xfffe) != iov->len) {
                smb2_set_error(smb2, "Unexpected size of Negotiate "
                               "request. Expected %d, got %d",
                               SMB2_NEGOTIATE_REQUEST_SIZE,
                               (int)iov->len);
                return -1;
        }

        req = calloc(1, sizeof(*req));
        if (req == NULL) {
                smb2_set_error(smb2, "Failed to allocate negotiate request");
                return -1;
        }

        pdu->payload = req;

        smb2_get_uint16(iov, 2, &req->dialect_count);
        smb2_get_uint16(iov, 4, &req->security_mode);
        /* 2 bytes reserved */
        smb2_get_uint32(iov, 8, &req->capabilities);
        memcpy(req->client_guid, iov->buf + 12, SMB2_GUID_SIZE);
        smb2_get_uint32(iov, 28, &req->negotiate_context_offset);
        smb2_get_uint16(iov, 32, &req->negotiate_context_count);

        /*
         * In SMB3.1.1 and later we have negotiate contexts at the end of the
         * blob but we can not compute how big they are from just
         * looking at the smb2 header of the fixed part of the negotiate reply
         * so just return all the remaining data as the variable size.
         * The contexts are technically where padding should be.
         */
        if (req->negotiate_context_count > 0) {
                return smb2->spl - SMB2_HEADER_SIZE -
                        (SMB2_NEGOTIATE_REQUEST_SIZE & 0xfffe);
        } else {
                return req->dialect_count * sizeof(uint16_t);
        }
}

static int
smb2_cipher_supported(uint16_t cipher)
{
        switch (cipher) {
        case SMB2_ENCRYPTION_AES_128_CCM:
#ifdef HAVE_OPENSSL
        case SMB2_ENCRYPTION_AES_128_GCM:
        case SMB2_ENCRYPTION_AES_256_GCM:
#endif
                return 1;
        }
        return 0;
}

/* Take the first cipher in the client's order that we support, or 0
 * when there is none, which the reply reports as no common cipher. */
static int
smb2_parse_encryption_request_context(struct smb2_context *smb2,
                              struct smb2_negotiate_request *req,
                              struct smb2_iovec *iov,
                              int offset, int len)
{
        uint16_t count, cipher;
        int i;

        smb2->cypher = 0;
        smb2->enc_cap_offered = 1;
        if (len < 2) {
                smb2_set_error(smb2, "Encryption context too short");
                return -1;
        }
        smb2_get_uint16(iov, offset, &count);
        if (2 + 2 * (int)count > len) {
                smb2_set_error(smb2, "Encryption context cipher count %d "
                               "does not fit in %d bytes", count, len);
                return -1;
        }
        for (i = 0; i < count; i++) {
                smb2_get_uint16(iov, offset + 2 + 2 * i, &cipher);
                if (smb2_cipher_supported(cipher)) {
                        smb2->cypher = cipher;
                        break;
                }
        }
        return 0;
}

static int
smb2_parse_netname_request_context(struct smb2_context *smb2,
                              struct smb2_negotiate_request *req,
                              struct smb2_iovec *iov,
                              int offset, int len)
{
        char *client;

        if (offset < 0 || len < 0 || (size_t)offset + (size_t)len > iov->len) {
                smb2_set_error(smb2, "Netname context extends beyond the "
                               "negotiate request");
                return -1;
        }
        client = discard_const(smb2_utf16_to_utf8((uint16_t *)(void *)(iov->buf + offset), len / 2));
        free(client);
        return 0;
}

static int
smb2_parse_negotiate_request_contexts(struct smb2_context *smb2,
                              struct smb2_negotiate_request *req,
                              struct smb2_iovec *iov,
                              int offset, int count)
{
        uint16_t type, len;

        while (count--) {
                /* the 8 byte context header must be present, and the context
                 * data it describes must fit in what is left of the buffer
                 */
                if (offset < 0 || (size_t)offset + 8 > iov->len) {
                        smb2_set_error(smb2, "Bad offset in negotiate context");
                        return -1;
                }
                smb2_get_uint16(iov, offset, &type);
                smb2_get_uint16(iov, offset + 2, &len);
                if ((size_t)len > iov->len - offset - 8) {
                        smb2_set_error(smb2, "Bad len in negotiate context");
                        return -1;
                }
                switch (type) {
                case SMB2_PREAUTH_INTEGRITY_CAP:
                        break;
                case SMB2_ENCRYPTION_CAP:
                        if (smb2_parse_encryption_request_context(smb2, req,
                                                          iov, offset + 8, len)) {
                                return -1;
                        }
                        break;
                case SMB2_NETNAME_NEGOTIATE_CONTEXT_ID:
                        if (smb2_parse_netname_request_context(smb2, req,
                                                          iov, offset + 8, len)) {
                                return -1;
                        }
                        break;
                case SMB2_SIGNING_CAP:
                case SMB2_COMPRESSION_CAP:
                case SMB2_TRANSPORT_CAP:
                case SMB2_RDMA_TRANSFORM_CAP:
                        break;
                case SMB2_CONTEXTTYPE_RESERVED:
                        /* used by samba for "posix extension cap" */
                        break;
                default:
                        smb2_set_error(smb2, "Unknown negotiate context "
                                       "type 0x%04x", type);
                        return -1;
                }
                offset += PAD_TO_64BIT(len + 8);
        }

        return 0;
}

int
smb2_process_negotiate_request_variable(struct smb2_context *smb2,
                               struct smb2_pdu *pdu)
{
        struct smb2_negotiate_request *req = (struct smb2_negotiate_request*)pdu->payload;
        struct smb2_iovec *iov = &smb2->in.iov[smb2->in.niov - 1];
        int offset;
        int has_0311 = 0;
		    uint32_t d;

        for (d = 0; d < req->dialect_count && d < SMB2_NEGOTIATE_MAX_DIALECTS; d++) {
                smb2_get_uint16(iov, d * 2, &req->dialects[d]);
                if (req->dialects[d] == 0x0311) {
                        has_0311 = 1;
                }
        }

        if (!req->negotiate_context_count) {
                return 0;
        }

        /* if dialects array does not contain 0311, there should be no interpretation of
         * negotiate contexts (its the client start time in non-0311 dialects) */
        if (!has_0311) {
                return 0;
        }

        offset = req->negotiate_context_offset - SMB2_HEADER_SIZE -
                (SMB2_NEGOTIATE_REQUEST_SIZE & 0xfffe);

        if (offset < 0 || offset > (int)iov->len) {
                return -1;
        }

        if (smb2_parse_negotiate_request_contexts(smb2, req, iov, offset,
                                          req->negotiate_context_count)) {
                return -1;
        }

        return 0;
}
