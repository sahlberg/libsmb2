/* -*-  mode:c; tab-width:8; c-basic-offset:8; indent-tabs-mode:nil;  -*- */
/*
   Copyright (C) 2026 by Ronnie Sahlberg <ronniesahlberg@gmail.com>

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/

/*
 * Internal helpers shared between the libdcerpc sources.
 */
#ifndef _DCERPC_PRIVATE_H_
#define _DCERPC_PRIVATE_H_

#include <dcerpc/dcerpc.h>

#ifndef discard_const
#define discard_const(ptr) ((void *)((intptr_t)(ptr)))
#endif

/* printf-style format checking where the compiler has it (not MSVC) */
#if defined(__GNUC__) || defined(__clang__)
#define DCERPC_PRINTF(fmt, args) __attribute__((format(printf, fmt, args)))
#else
#define DCERPC_PRINTF(fmt, args)
#endif

/* A UTF-16LE string; val[] holds len code units in little-endian order */
struct dcerpc_utf16_buf {
        int len;
        uint16_t val[1];
};

int dcerpc_utf8_is_valid(const char *utf8);
/* NULL if utf8 is not valid UTF-8. Release with free(). */
struct dcerpc_utf16_buf *dcerpc_utf8_to_utf16(const char *utf8);
/* Unpaired surrogates become U+FFFD. Release with free(). */
char *dcerpc_utf16_to_utf8(const uint16_t *utf16, size_t len);

struct dcerpc_context;
struct dcerpc_iovec;
int dcerpc_set_uint8(struct dcerpc_context *ctx, struct dcerpc_iovec *iov, uint8_t value);

struct dcerpc_pdu;
uint32_t dcerpc_pdu_direction(struct dcerpc_pdu *pdu);
enum dcerpc_encoding dcerpc_pdu_encoding(struct dcerpc_pdu *pdu);
int dcerpc_pdu_is_conformance_run(struct dcerpc_pdu *pdu);
void dcerpc_pdu_raise_max_alignment(struct dcerpc_pdu *pdu, int alignment);
int dcerpc_get_cr(struct dcerpc_pdu *pdu);

int dcerpc_align_3264(struct dcerpc_pdu *pdu, struct dcerpc_iovec *iov);
/* A varying byte array field checked against size_is and length_is */
int dcerpc_varying_bytes_checked_coder(char *name, struct dcerpc_context *ctx,
                                       struct dcerpc_pdu *pdu,
                                       struct dcerpc_iovec *iov, void *ptr);
/* An array for a decoder, refused if count can not be in what is left */
void *dcerpc_alloc_array(struct dcerpc_pdu *pdu, struct dcerpc_iovec *iov,
                         uint64_t count, size_t esize);

struct dcerpc_server_call;
void dcerpc_pdu_set_server_call(struct dcerpc_pdu *pdu,
                                struct dcerpc_server_call *call);

/* RPC_SID coder for all non-NDR encodings */
int text_sid_coder(char *name, struct dcerpc_context *dce,
                   struct dcerpc_pdu *pdu,
                   struct dcerpc_iovec *iov, void *ptr);

/* YAML/JSON helpers */
char *dcerpc_pdu_yaml_key(struct dcerpc_pdu *pdu);
char *dcerpc_pdu_yaml_val(struct dcerpc_pdu *pdu);
void dcerpc_pdu_clear_yaml_key(struct dcerpc_pdu *pdu);
char *dcerpc_pdu_json_key(struct dcerpc_pdu *pdu);
int dcerpc_json_next_key(struct dcerpc_pdu *pdu, struct dcerpc_iovec *iov);
/* MS-DTYP packet-form data is always little-endian; calls nest. */
/* -1, with the error set, for a type that has no XDR form */
int dcerpc_xdr_refuse(struct dcerpc_context *dce, struct dcerpc_pdu *pdu,
                      const char *type);

void dcerpc_pdu_packet_form_begin(struct dcerpc_pdu *pdu);
void dcerpc_pdu_packet_form_end(struct dcerpc_pdu *pdu);

/* A tower asking ept_map for interface over ncacn_ip_tcp */
#define DCERPC_EPM_TCP_TOWER_LEN 75
void dcerpc_epm_tcp_tower(const p_syntax_id_t *interface,
                          uint8_t tower[DCERPC_EPM_TCP_TOWER_LEN]);

/* Errors are kept in the context, for dcerpc_get_error() */
void dcerpc_set_error(struct dcerpc_context *dce, const char *error_string,
                      ...) DCERPC_PRINTF(2, 3);

struct dcerpc_transport_ops;
struct dcerpc_gss;
struct dcerpc_schannel;
struct dcerpc_cb_data;

struct dcerpc_context {
        struct smb2_context *smb2;
        int destroying;
        int busy;               /* destroying waits for this to be 0 */
        /*
         * Set when dcerpc_create_context_smb() allocated/connected the
         * smb2 context. dcerpc_destroy_context() will then disconnect
         * the IPC$ share and free smb2.
         */
        int owns_smb2;
        char *path;             /* of the pipe */
        char *server;           /* over TCP */
        p_syntax_id_t *syntax;

        /* The transport, while there is a connection or one is made */
        const struct dcerpc_transport_ops *ops;
        void *transport;
        int association_error;  /* -errno that ended it, 0 while it is good */
        struct dcerpc_cb_data *connecting; /* who waits to be connected */
        /*
         * The calls without a reply yet, in the order they were made. The
         * first in_flight of them have been sent.
         */
        struct dcerpc_pdu *calls;
        int in_flight;
        int multiplex;          /* the BIND_ACK agreed to several calls */
        /* received, but not a complete PDU yet */
        uint8_t *in_buf;
        size_t in_len;
        int64_t deadline;       /* the server must say something, or 0 */
        int timeout;            /* seconds */
        int ndr;                /* to offer: 0 both, 1 NDR32, 2 NDR64 */

        uint8_t tctx_id; /* presentation context ID: 0 NDR32, 1 NDR64 */
        uint8_t packed_drep[4];
        uint32_t call_id;
        uint16_t max_xmit_frag; /* server's max_recv_frag from BIND_ACK */
        /*
         * RPC-level security, from dcerpc_set_schannel(): the secure
         * channel (the caller's), the auth level, and the names the bind
         * gives for it. header_sign is set when the BIND_ACK agreed to
         * sign PDU headers too.
         * Or from dcerpc_set_kerberos(): krb5 is set, with whose
         * credentials to use for what target, and gss is the security
         * context once connecting. At most one of sch and krb5 is set.
         */
        struct dcerpc_schannel *sch;
        int krb5;
        char *krb5_principal;
        char *krb5_password;
        char *krb5_target;
        struct dcerpc_gss *gss;
        uint8_t auth_level;
        char *auth_domain;
        char *auth_computer;
        int header_sign;
        dcerpc_stub_cb stub_cb;
        void *stub_cb_data;
        char error_string[1024];
};

/*
 * A transport carries the bytes of PDUs between the RPC layer (dcerpc.c)
 * and the server. It knows nothing about calls, security or what a PDU
 * is. transport is its own structure for one connection. Functions that
 * return an int return 0, or -errno and set the error.
 */
struct dcerpc_transport_ops {
        /* Start connecting, which ends with dcerpc_transport_opened() */
        int (*open)(void *transport);
        /*
         * Send a fragment, after the ones before it. buf is copied. The
         * flags are DCERPC_SEND_*.
         */
        int (*send)(void *transport, const uint8_t *buf, size_t len,
                    int flags);
        /*
         * There are replies to come: see to it that they are received. It
         * is called after each send() of a whole call and after each
         * dcerpc_transport_received(), and may have nothing to do.
         */
        int (*recv_more)(void *transport);
        /*
         * The RPC layer forgets about transport, and wants to hear no more
         * from it. Can be called from within an upcall.
         */
        void (*close)(void *transport);

        /* For the application's event loop, as dcerpc_get_fd() etc. */
        int (*get_fd)(void *transport);
        int (*which_events)(void *transport);
        int (*service)(void *transport, int revents);
};

/*
 * This ends a call, and nothing more is sent before the reply to it. So
 * sending it and receiving the reply can be one operation.
 */
#define DCERPC_SEND_ALONE 0x01

/*
 * The upcalls, from a transport to the RPC layer. Any of them can make it
 * close the transport. A connection that failed once is over.
 */
void dcerpc_transport_opened(struct dcerpc_context *dce, int status);
void dcerpc_transport_received(struct dcerpc_context *dce,
                               const uint8_t *buf, size_t len);
void dcerpc_transport_failed(struct dcerpc_context *dce, int status);

/*
 * For the functions of a transport that connect: dcerpc_connect() takes
 * over transport, whatever happens. If it returns 0, cb is called when the
 * bind is done, or -errno if it is not called.
 */
int dcerpc_connect(struct dcerpc_context *dce,
                   const struct dcerpc_transport_ops *ops, void *transport,
                   dcerpc_cb cb, void *cb_data);
void dcerpc_close_transport(struct dcerpc_context *dce);
void dcerpc_start_timer(struct dcerpc_context *dce);
/* -EINVAL, with the error set, for a context without smb2 */
int dcerpc_need_smb2(struct dcerpc_context *dce);
/* To wait for one */
struct dcerpc_sync_cb_data;
struct dcerpc_sync_cb_data *dcerpc_sync_create(struct dcerpc_context *dce);
void dcerpc_call_sync_cb(struct dcerpc_context *dce, int status,
                         void *command_data, void *cb_data);
int dcerpc_sync_connect(struct dcerpc_context *dce,
                        struct dcerpc_sync_cb_data *scb, int rc);

/* dcerpc-smb2.c: disconnect and free an smb2 context the library made */
void dcerpc_smb2_disconnect(struct smb2_context *smb2);

/* dcerpc-gss.c: Kerberos. After a failure dcerpc_gss_error() has why. */
struct dcerpc_gss;
struct dcerpc_gss *dcerpc_gss_create(void);
void dcerpc_gss_destroy(struct dcerpc_gss *gss);
const char *dcerpc_gss_error(const struct dcerpc_gss *gss);
int dcerpc_gss_init(struct dcerpc_gss *gss, const char *principal,
                    const char *password, const char *target, int seal);
int dcerpc_gss_step(struct dcerpc_gss *gss, const uint8_t *in, size_t in_len,
                    uint8_t **out, size_t *out_len);
/* The server's side of dcerpc_gss_step(), with the default keytab */
int dcerpc_gss_accept(struct dcerpc_gss *gss, int seal, const uint8_t *in,
                      size_t in_len, uint8_t **out, size_t *out_len);
/*
 * Who the client is, once dcerpc_gss_accept() has returned 0: the
 * principal, and the local user it is, NULL if there is none.
 */
const char *dcerpc_gss_principal(const struct dcerpc_gss *gss);
const char *dcerpc_gss_local_user(const struct dcerpc_gss *gss);
size_t dcerpc_gss_token_len(struct dcerpc_gss *gss, int seal, size_t len);
int dcerpc_gss_protect(struct dcerpc_gss *gss, int seal, uint8_t *msg,
                       size_t pre, size_t data, size_t post,
                       uint8_t *token, size_t token_len);
int dcerpc_gss_unprotect(struct dcerpc_gss *gss, int seal, uint8_t *msg,
                         size_t pre, size_t data, size_t post,
                         uint8_t *token, size_t token_len);

#endif /* !_DCERPC_PRIVATE_H_ */
