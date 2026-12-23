/* -*-  mode:c; tab-width:8; c-basic-offset:8; indent-tabs-mode:nil;  -*- */
/*
   Copyright (C) 2026 by Ronnie Sahlberg <ronniesahlberg@gmail.com>

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/

/*
 * Kerberos for the RPC layer (auth type 16, [MS-RPCE] 2.2.1.1.7) with
 * GSS-API, in DCE style: the AP exchange has a third leg, and a sealed
 * message has a detached token instead of a header and a trailer.
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#ifdef HAVE_GSSAPI

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <gssapi/gssapi.h>
#include <gssapi/gssapi_ext.h>
#include <gssapi/gssapi_krb5.h>

#include <dcerpc/dcerpc.h>
#include "dcerpc-private.h"

static gss_OID_desc krb5_mech = {
        9, "\x2a\x86\x48\x86\xf7\x12\x01\x02\x02"
};

struct dcerpc_gss {
        gss_ctx_id_t context;
        gss_name_t target;
        gss_cred_id_t cred;
        OM_uint32 flags;
        int established;
        char *principal;        /* the client, on a server */
        char *local_user;
        char error[512];
};

static void
gss_append_status(struct dcerpc_gss *gss, OM_uint32 status, int type)
{
        OM_uint32 more = 0, min;

        do {
                gss_buffer_desc text = GSS_C_EMPTY_BUFFER;
                size_t used = strlen(gss->error);

                if (GSS_ERROR(gss_display_status(&min, status, type,
                                                 &krb5_mech, &more, &text))) {
                        return;
                }
                snprintf(gss->error + used, sizeof(gss->error) - used,
                         ": %.*s", (int)text.length, (char *)text.value);
                gss_release_buffer(&min, &text);
        } while (more);
}

static void
gss_set_failed(struct dcerpc_gss *gss, const char *what, OM_uint32 maj,
               OM_uint32 min)
{
        snprintf(gss->error, sizeof(gss->error), "%s", what);
        gss_append_status(gss, maj, GSS_C_GSS_CODE);
        if (min) {
                gss_append_status(gss, min, GSS_C_MECH_CODE);
        }
}

const char *
dcerpc_gss_error(const struct dcerpc_gss *gss)
{
        return gss->error;
}

struct dcerpc_gss *
dcerpc_gss_create(void)
{
        struct dcerpc_gss *gss = calloc(1, sizeof(*gss));

        if (gss != NULL) {
                gss->context = GSS_C_NO_CONTEXT;
                gss->target = GSS_C_NO_NAME;
                gss->cred = GSS_C_NO_CREDENTIAL;
        }
        return gss;
}

void
dcerpc_gss_destroy(struct dcerpc_gss *gss)
{
        OM_uint32 min;

        if (gss == NULL) {
                return;
        }
        if (gss->context != GSS_C_NO_CONTEXT) {
                gss_delete_sec_context(&min, &gss->context,
                                       GSS_C_NO_BUFFER);
        }
        if (gss->target != GSS_C_NO_NAME) {
                gss_release_name(&min, &gss->target);
        }
        if (gss->cred != GSS_C_NO_CREDENTIAL) {
                gss_release_cred(&min, &gss->cred);
        }
        free(gss->principal);
        free(gss->local_user);
        free(gss);
}

int
dcerpc_gss_init(struct dcerpc_gss *gss, const char *principal,
                const char *password, const char *target, int seal)
{
        gss_OID_set_desc mechs = { 1, &krb5_mech };
        gss_name_t name = GSS_C_NO_NAME;
        gss_buffer_desc buf;
        OM_uint32 maj, min, min2;

        buf.value = discard_const(target);
        buf.length = strlen(target);
        /* service/host[@REALM] is a principal, service@host is not */
        maj = gss_import_name(&min, &buf, strchr(target, '/') ?
                              (gss_OID)GSS_KRB5_NT_PRINCIPAL_NAME :
                              GSS_C_NT_HOSTBASED_SERVICE, &gss->target);
        if (GSS_ERROR(maj)) {
                gss_set_failed(gss, "Bad Kerberos target name", maj, min);
                return -1;
        }
        gss->flags = GSS_C_MUTUAL_FLAG | GSS_C_REPLAY_FLAG |
                GSS_C_SEQUENCE_FLAG | GSS_C_INTEG_FLAG | GSS_C_DCE_STYLE |
                (seal ? GSS_C_CONF_FLAG : 0);
        if (principal == NULL) {
                /* whatever GSS-API finds: KRB5CCNAME, a client keytab */
                return 0;
        }

        buf.value = discard_const(principal);
        buf.length = strlen(principal);
        maj = gss_import_name(&min, &buf, GSS_C_NT_USER_NAME, &name);
        if (GSS_ERROR(maj)) {
                gss_set_failed(gss, "Bad Kerberos principal", maj, min);
                return -1;
        }
        if (password != NULL) {
                buf.value = discard_const(password);
                buf.length = strlen(password);
                maj = gss_acquire_cred_with_password(&min, name, &buf,
                                                     GSS_C_INDEFINITE, &mechs,
                                                     GSS_C_INITIATE,
                                                     &gss->cred, NULL, NULL);
        } else {
                maj = gss_acquire_cred(&min, name, GSS_C_INDEFINITE, &mechs,
                                       GSS_C_INITIATE, &gss->cred, NULL,
                                       NULL);
        }
        gss_release_name(&min2, &name);
        if (GSS_ERROR(maj)) {
                gss_set_failed(gss, "No Kerberos credentials", maj, min);
                return -1;
        }
        return 0;
}

/* Move the token gssapi made, if any, to *out. Returns 0, or -1. */
static int
gss_take_token(struct dcerpc_gss *gss, gss_buffer_t tok, uint8_t **out,
               size_t *out_len)
{
        OM_uint32 min;
        int rc = 0;

        if (tok->length) {
                *out = malloc(tok->length);
                if (*out == NULL) {
                        snprintf(gss->error, sizeof(gss->error),
                                 "Out of memory");
                        rc = -1;
                } else {
                        memcpy(*out, tok->value, tok->length);
                        *out_len = tok->length;
                }
        }
        gss_release_buffer(&min, tok);
        return rc;
}

/*
 * The next leg of the AP exchange: in is the peer's token, NULL for the
 * first leg. *out, malloc()ed, is the token to send, NULL if there is
 * none. Returns 0 once the context is established, 1 if the peer has to
 * answer first, -1 on failure.
 */
int
dcerpc_gss_step(struct dcerpc_gss *gss, const uint8_t *in, size_t in_len,
                uint8_t **out, size_t *out_len)
{
        gss_buffer_desc itok, otok = GSS_C_EMPTY_BUFFER;
        OM_uint32 maj, min, min2, got = 0;

        *out = NULL;
        *out_len = 0;
        itok.value = discard_const(in);
        itok.length = in_len;
        maj = gss_init_sec_context(&min, gss->cred, &gss->context,
                                   gss->target, &krb5_mech, gss->flags, 0,
                                   GSS_C_NO_CHANNEL_BINDINGS,
                                   in ? &itok : GSS_C_NO_BUFFER, NULL, &otok,
                                   &got, NULL);
        if (GSS_ERROR(maj)) {
                gss_set_failed(gss, "Kerberos authentication failed", maj,
                               min);
                gss_release_buffer(&min2, &otok);
                return -1;
        }
        if (gss_take_token(gss, &otok, out, out_len)) {
                return -1;
        }
        if (maj & GSS_S_CONTINUE_NEEDED) {
                return 1;
        }
        /* Not less than was asked for, above all mutual authentication */
        if ((got & gss->flags) != gss->flags) {
                snprintf(gss->error, sizeof(gss->error), "Kerberos context "
                         "lacks flags 0x%x", gss->flags & ~got);
                free(*out);
                *out = NULL;
                return -1;
        }
        gss->established = 1;
        return 0;
}

/* A NUL terminated copy of buf, NULL if it has a NUL itself */
static char *
gss_dup_string(const gss_buffer_desc *buf)
{
        char *s;

        if (buf->length == 0 || memchr(buf->value, 0, buf->length)) {
                return NULL;
        }
        s = malloc(buf->length + 1);
        if (s != NULL) {
                memcpy(s, buf->value, buf->length);
                s[buf->length] = '\0';
        }
        return s;
}

/* Who the client is. No local user is not an error here. */
static int
gss_get_client(struct dcerpc_gss *gss, gss_name_t name)
{
        gss_buffer_desc buf = GSS_C_EMPTY_BUFFER;
        OM_uint32 maj, min;

        maj = gss_display_name(&min, name, &buf, NULL);
        if (GSS_ERROR(maj)) {
                gss_set_failed(gss, "Kerberos client name", maj, min);
                return -1;
        }
        gss->principal = gss_dup_string(&buf);
        gss_release_buffer(&min, &buf);
        if (gss->principal == NULL) {
                snprintf(gss->error, sizeof(gss->error),
                         "Bad Kerberos client name");
                return -1;
        }
        maj = gss_localname(&min, name, &krb5_mech, &buf);
        if (!GSS_ERROR(maj)) {
                gss->local_user = gss_dup_string(&buf);
                gss_release_buffer(&min, &buf);
        }
        return 0;
}

int
dcerpc_gss_accept(struct dcerpc_gss *gss, int seal, const uint8_t *in,
                  size_t in_len, uint8_t **out, size_t *out_len)
{
        OM_uint32 want = GSS_C_MUTUAL_FLAG | GSS_C_REPLAY_FLAG |
                GSS_C_SEQUENCE_FLAG | GSS_C_INTEG_FLAG | GSS_C_DCE_STYLE |
                (seal ? GSS_C_CONF_FLAG : 0);
        gss_buffer_desc itok, otok = GSS_C_EMPTY_BUFFER;
        gss_name_t name = GSS_C_NO_NAME;
        gss_OID mech = GSS_C_NO_OID;
        OM_uint32 maj, min, min2, got = 0;
        int rc = -1;

        *out = NULL;
        *out_len = 0;
        itok.value = discard_const(in);
        itok.length = in_len;
        maj = gss_accept_sec_context(&min, &gss->context,
                                     GSS_C_NO_CREDENTIAL, &itok,
                                     GSS_C_NO_CHANNEL_BINDINGS, &name, &mech,
                                     &otok, &got, NULL, NULL);
        if (GSS_ERROR(maj)) {
                gss_set_failed(gss, "Kerberos authentication failed", maj,
                               min);
                gss_release_buffer(&min2, &otok);
                goto out;
        }
        if (gss_take_token(gss, &otok, out, out_len)) {
                goto out;
        }
        if (maj & GSS_S_CONTINUE_NEEDED) {
                rc = 1;
                goto out;
        }
        /* The token chose the mechanism: it has to be Kerberos itself */
        if (mech == GSS_C_NO_OID || mech->length != krb5_mech.length ||
            memcmp(mech->elements, krb5_mech.elements, mech->length)) {
                snprintf(gss->error, sizeof(gss->error),
                         "The client did not use Kerberos");
                goto out;
        }
        if ((got & want) != want) {
                snprintf(gss->error, sizeof(gss->error), "Kerberos context "
                         "lacks flags 0x%x", want & ~got);
                goto out;
        }
        if (gss_get_client(gss, name)) {
                goto out;
        }
        gss->established = 1;
        rc = 0;
 out:
        if (name != GSS_C_NO_NAME) {
                gss_release_name(&min2, &name);
        }
        if (rc < 0) {
                free(*out);
                *out = NULL;
        }
        return rc;
}

const char *
dcerpc_gss_principal(const struct dcerpc_gss *gss)
{
        return gss->principal;
}

const char *
dcerpc_gss_local_user(const struct dcerpc_gss *gss)
{
        return gss->local_user;
}

/* The length of the token protecting len bytes, 0 on failure */
size_t
dcerpc_gss_token_len(struct dcerpc_gss *gss, int seal, size_t len)
{
        gss_iov_buffer_desc iov[2];
        OM_uint32 maj, min;

        if (!gss->established) {
                return 0;
        }
        memset(iov, 0, sizeof(iov));
        iov[0].type = seal ? GSS_IOV_BUFFER_TYPE_HEADER :
                GSS_IOV_BUFFER_TYPE_MIC_TOKEN;
        iov[1].type = GSS_IOV_BUFFER_TYPE_DATA;
        iov[1].buffer.length = len;
        if (seal) {
                maj = gss_wrap_iov_length(&min, gss->context, 1,
                                          GSS_C_QOP_DEFAULT, NULL, iov, 2);
        } else {
                maj = gss_get_mic_iov_length(&min, gss->context,
                                             GSS_C_QOP_DEFAULT, iov, 2);
        }
        if (GSS_ERROR(maj)) {
                gss_set_failed(gss, "Kerberos token length", maj, min);
                return 0;
        }
        return iov[0].buffer.length;
}

/*
 * A message is pre, data and post, back to back at msg: all of it is
 * signed, data is what is sealed.
 */
static void
gss_message_iov(gss_iov_buffer_desc iov[4], uint8_t *msg, size_t pre,
                size_t data, size_t post, uint8_t *token, size_t token_len)
{
        memset(iov, 0, 4 * sizeof(iov[0]));
        iov[0].type = GSS_IOV_BUFFER_TYPE_HEADER;
        iov[0].buffer.value = token;
        iov[0].buffer.length = token_len;
        iov[1].type = pre ? GSS_IOV_BUFFER_TYPE_SIGN_ONLY :
                GSS_IOV_BUFFER_TYPE_EMPTY;
        iov[1].buffer.value = msg;
        iov[1].buffer.length = pre;
        iov[2].type = GSS_IOV_BUFFER_TYPE_DATA;
        iov[2].buffer.value = msg + pre;
        iov[2].buffer.length = data;
        iov[3].type = post ? GSS_IOV_BUFFER_TYPE_SIGN_ONLY :
                GSS_IOV_BUFFER_TYPE_EMPTY;
        iov[3].buffer.value = msg + pre + data;
        iov[3].buffer.length = post;
}

int
dcerpc_gss_protect(struct dcerpc_gss *gss, int seal, uint8_t *msg,
                   size_t pre, size_t data, size_t post,
                   uint8_t *token, size_t token_len)
{
        OM_uint32 maj, min;

        if (!gss->established) {
                return -1;
        }
        if (seal) {
                gss_iov_buffer_desc iov[4];
                int conf = 0;

                gss_message_iov(iov, msg, pre, data, post, token, token_len);
                maj = gss_wrap_iov(&min, gss->context, 1, GSS_C_QOP_DEFAULT,
                                   &conf, iov, 4);
                if (GSS_ERROR(maj) || !conf ||
                    iov[0].buffer.length != token_len) {
                        gss_set_failed(gss, "gss_wrap_iov", maj, min);
                        return -1;
                }
        } else {
                gss_buffer_desc in, mic = GSS_C_EMPTY_BUFFER;
                int bad;

                in.value = msg;
                in.length = pre + data + post;
                maj = gss_get_mic(&min, gss->context, GSS_C_QOP_DEFAULT, &in,
                                  &mic);
                if (GSS_ERROR(maj)) {
                        gss_set_failed(gss, "gss_get_mic", maj, min);
                        return -1;
                }
                bad = mic.length != token_len;
                if (!bad) {
                        memcpy(token, mic.value, token_len);
                }
                gss_release_buffer(&min, &mic);
                if (bad) {
                        snprintf(gss->error, sizeof(gss->error),
                                 "gss_get_mic: unexpected token length");
                        return -1;
                }
        }
        return 0;
}

/* Any status but complete is refused: also a replay or a gap */
int
dcerpc_gss_unprotect(struct dcerpc_gss *gss, int seal, uint8_t *msg,
                     size_t pre, size_t data, size_t post,
                     uint8_t *token, size_t token_len)
{
        OM_uint32 maj, min;

        if (!gss->established) {
                return -1;
        }
        if (seal) {
                gss_iov_buffer_desc iov[4];
                int conf = 0;

                gss_message_iov(iov, msg, pre, data, post, token, token_len);
                maj = gss_unwrap_iov(&min, gss->context, &conf, NULL, iov, 4);
                if (maj != GSS_S_COMPLETE) {
                        gss_set_failed(gss, "gss_unwrap_iov", maj, min);
                        return -1;
                }
                if (!conf) {
                        snprintf(gss->error, sizeof(gss->error),
                                 "gss_unwrap_iov: message was not sealed");
                        return -1;
                }
        } else {
                gss_buffer_desc in, mic;

                in.value = msg;
                in.length = pre + data + post;
                mic.value = token;
                mic.length = token_len;
                maj = gss_verify_mic(&min, gss->context, &in, &mic, NULL);
                if (maj != GSS_S_COMPLETE) {
                        gss_set_failed(gss, "gss_verify_mic", maj, min);
                        return -1;
                }
        }
        return 0;
}

#else
/* ISO C wants something in every translation unit */
typedef int dcerpc_gss_not_built;
#endif /* HAVE_GSSAPI */
