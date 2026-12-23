/* -*-  mode:c; tab-width:8; c-basic-offset:8; indent-tabs-mode:nil;  -*- */
/*
 * ONC RPC ([RFC 5531]) with XDR over TCP, for serviced.c: the same stubs that
 * serve DCE/RPC, reached as the procedures of a program. Also a client for
 * the local portmapper, to register the program.
 */
/*
   Copyright (C) 2026 by Ronnie Sahlberg <ronniesahlberg@gmail.com>

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/

#ifndef _DCERPCD_ONC_H_
#define _DCERPCD_ONC_H_

#include <stddef.h>
#include <stdint.h>

#include <dcerpc/dcerpc.h>

/* An interface: its version is that of the program, an opnum a procedure */
struct onc_program {
        uint32_t program;
        uint32_t version;
        const struct dcerpc_procedure *procs;
        const struct dcerpc_stub *stubs;
};

/* A client's connection. programs ends with a NULL procs. */
struct onc_conn;
struct onc_conn *onc_conn_create(const struct onc_program *programs);
void onc_conn_destroy(struct onc_conn *c);
/*
 * Bytes the client sent. The stub of every complete call is run. If allowed
 * is 0 calls are rejected, except for the NULL procedure. Returns -1 if the
 * connection is to be closed.
 */
int onc_conn_write(struct onc_conn *c, const uint8_t *data, size_t len,
                   int allowed);
/* Bytes to send to the client, 0 if there are none */
size_t onc_conn_read(struct onc_conn *c, uint8_t *buf, size_t max);

/*
 * Tell the portmapper of this host that the program is on this TCP port, over
 * IPv4 and if ipv6 is set also over IPv6. An older registration of ours for
 * it is replaced. Returns 0, or -1 with the reason in *error.
 */
int onc_register(uint32_t program, uint32_t version, uint16_t port, int ipv6,
                 const char **error);
int onc_unregister(uint32_t program, uint32_t version, const char **error);

#endif /* !_DCERPCD_ONC_H_ */
