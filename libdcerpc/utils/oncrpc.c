/* -*-  mode:c; tab-width:8; c-basic-offset:8; indent-tabs-mode:nil;  -*- */
/*
   Copyright (C) 2026 by Ronnie Sahlberg <ronniesahlberg@gmail.com>

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/


/*
 * Call an ONC RPC ([RFC 5531]) program over TCP: the requests are YAML,
 * coded as XDR with the coders that idlcomp generated from the program's
 * IDL, and the replies are printed as YAML (or JSON).
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#include <dcerpc/dcerpc.h>

#include "oncrpc_coder.h"
#include "pmap_coder.h"
#include <dcerpc/srvsvc.h>

#define RPC_VERSION     2
#define RPC_PORT        "111"
#define RPC_TIMEOUT     30
#define RPC_LAST_FRAG   0x80000000U
#define RPC_MAX_REPLY   (16 * 1024 * 1024)
#define MAX_REQUESTS    64

static const struct program {
        uint32_t program;
        p_syntax_id_t *interface;       /* .vers is the program version */
        struct dcerpc_procedure *procs;
} programs[] = {
        { pmap2_PROGRAM, &pmap2_interface, pmap2_procs },
        { pmap3_PROGRAM, &pmap3_interface, pmap3_procs },
        { pmap4_PROGRAM, &pmap4_interface, pmap4_procs },
        { srvsvc_PROGRAM, &srvsvc_interface, srvsvc_procs },
};

static enum dcerpc_encoding output_encoding = ENCODING_YAML;
static int show_header;
static int show_hex;

static void usage(int status)
{
        fprintf(stderr, "Usage:\n"
                "oncrpc [-j|--json] [-H|--header] <rpc-url> [request.yaml]\n\n"
                "  -j, --json    Encode replies as JSON instead of YAML\n"
                "  -H, --header  Also show each call, with its RPC header,\n"
                "                and the RPC header of each reply\n"
                "  -x, --hex     Also show the XDR of each call and reply,\n"
                "                as od -A x -t x1z does\n\n"
                "URL format: rpc://<host>[:<port>]/<program>/<version>\n"
                "The program is a number or a name from /etc/rpc. If\n"
                "the port is omitted the portmapper on the host is asked for "
                "it.\n"
                "Request file is YAML (or stdin if omitted). Multiple requests\n"
                "in one file are separated by a line consisting of only ---.\n");
        exit(status);
}

/* A program number, or the number of a name or alias in /etc/rpc */
static int resolve_program(const char *name, uint32_t *program)
{
        char line[1024];
        char *end, *tok, *save;
        unsigned long n;
        FILE *f;

        if (isdigit((unsigned char)name[0])) {
                errno = 0;
                n = strtoul(name, &end, 0);
                if (errno || *end || n > UINT32_MAX) {
                        return -1;
                }
                *program = (uint32_t)n;
                return 0;
        }

        f = fopen("/etc/rpc", "r");
        if (f == NULL) {
                return -1;
        }
        while (fgets(line, sizeof(line), f)) {
                const char *prog;
                char *hash = strchr(line, '#');

                if (hash) {
                        *hash = '\0';
                }
                prog = strtok_r(line, " \t\n", &save);
                tok = strtok_r(NULL, " \t\n", &save);
                if (prog == NULL || tok == NULL) {
                        continue;
                }
                n = strtoul(tok, &end, 10);
                if (*end || n > UINT32_MAX) {
                        continue;
                }
                for (; prog; prog = strtok_r(NULL, " \t\n", &save)) {
                        if (!strcmp(prog, name)) {
                                fclose(f);
                                *program = (uint32_t)n;
                                return 0;
                        }
                }
        }
        fclose(f);
        return -1;
}

/*
 * rpc://host[:port]/program/version, split in place. port is NULL if it is
 * omitted.
 */
static int parse_url(char *url, char **host, char **port, char **program,
                     char **version)
{
        char *p;

        if (strncmp(url, "rpc://", 6)) {
                return -1;
        }
        *host = url + 6;
        p = strchr(*host, '/');
        if (p == NULL) {
                return -1;
        }
        *p++ = '\0';
        *program = p;
        p = strchr(p, '/');
        if (p == NULL) {
                return -1;
        }
        *p++ = '\0';
        *version = p;
        if (**program == '\0' || **version == '\0' || strchr(p, '/')) {
                return -1;
        }

        *port = NULL;
        if (**host == '[') {
                p = strchr(*host, ']');
                if (p == NULL) {
                        return -1;
                }
                *p++ = '\0';
                (*host)++;
        } else {
                p = strrchr(*host, ':');
                if (p && strchr(*host, ':') != p) {
                        p = NULL;       /* a bare IPv6 address */
                }
        }
        if (p && *p == ':') {
                *p++ = '\0';
                *port = p;
        } else if (p && *p) {
                return -1;
        }
        return **host ? 0 : -1;
}

static int connect_addr(const struct addrinfo *a)
{
        struct timeval tv = { .tv_sec = RPC_TIMEOUT };
        int fd, err;

        fd = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
        if (fd == -1) {
                return -1;
        }
        if (connect(fd, a->ai_addr, a->ai_addrlen)) {
                err = errno;
                close(fd);
                errno = err;
                return -1;
        }
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        return fd;
}

static int read_full(int fd, void *buf, size_t len)
{
        uint8_t *p = buf;
        ssize_t n;

        while (len) {
                n = read(fd, p, len);
                if (n < 0 && errno == EINTR) {
                        continue;
                }
                if (n <= 0) {
                        return -1;
                }
                p += n;
                len -= n;
        }
        return 0;
}

/* One record: the message as a single last fragment ([RFC 5531] 11) */
static int send_record(int fd, const uint8_t *buf, size_t len)
{
        uint8_t mark[4];
        struct iovec iov[2];
        size_t total = sizeof(mark) + len;
        ssize_t n;

        mark[0] = (uint8_t)((RPC_LAST_FRAG | len) >> 24);
        mark[1] = (uint8_t)(len >> 16);
        mark[2] = (uint8_t)(len >> 8);
        mark[3] = (uint8_t)len;
        iov[0] = (struct iovec){ .iov_base = mark, .iov_len = sizeof(mark) };
        iov[1] = (struct iovec){ .iov_base = (void *)buf, .iov_len = len };
        n = writev(fd, iov, 2);
        if (n < 0 || (size_t)n != total) {
                /* a short write of a small call is not worth a loop */
                return -1;
        }
        return 0;
}

/* A record of one or more fragments, into a malloc()ed buffer */
static uint8_t *recv_record(int fd, size_t *len)
{
        uint8_t mark[4], *buf = NULL, *tmp;
        uint32_t m, frag;

        *len = 0;
        do {
                if (read_full(fd, mark, sizeof(mark))) {
                        goto fail;
                }
                m = (uint32_t)mark[0] << 24 | mark[1] << 16 | mark[2] << 8 |
                        mark[3];
                frag = m & ~RPC_LAST_FRAG;
                if (frag > RPC_MAX_REPLY - *len) {
                        fprintf(stderr, "Reply larger than %d bytes\n",
                                RPC_MAX_REPLY);
                        goto fail;
                }
                tmp = realloc(buf, *len + frag + 1);
                if (tmp == NULL) {
                        goto fail;
                }
                buf = tmp;
                if (read_full(fd, buf + *len, frag)) {
                        goto fail;
                }
                *len += frag;
        } while (!(m & RPC_LAST_FRAG));
        return buf;
 fail:
        free(buf);
        return NULL;
}

/*
 * label, then buf as od -A x -t x1z prints it, where buf is at offset
 * base of the message, as with od -j base
 */
static void print_hex(const char *label, const uint8_t *buf, size_t len,
                      size_t base)
{
        size_t i, j;

        printf("%s:\n", label);
        for (i = 0; i < len; i += 16) {
                printf("%06zx", base + i);
                for (j = i; j < i + 16; j++) {
                        if (j < len) {
                                printf(" %02x", buf[j]);
                        } else {
                                printf("   ");
                        }
                }
                printf("  >");
                for (j = i; j < i + 16 && j < len; j++) {
                        putchar(buf[j] >= 0x20 && buf[j] < 0x7f ? buf[j] : '.');
                }
                printf("<\n");
        }
        printf("%06zx\n\n", base + len);
}

/*
 * Print obj, coded by coder, as YAML or JSON. banner starts a new
 * document; without it obj continues the one before.
 */
static int print_obj(struct dcerpc_context *dce, char *name, void *obj,
                     int size, void *req, dcerpc_coder coder, int banner)
{
        struct dcerpc_iovec out = {0};
        struct dcerpc_pdu *pdu;
        int ret = 0;

        pdu = dcerpc_allocate_pdu(dce, DCERPC_ENCODE | output_encoding, size);
        if (pdu == NULL) {
                return -1;
        }
        dcerpc_set_request(pdu, req);
        if (dcerpc_do_coder(name, dce, pdu, &out, obj, coder)) {
                fprintf(stderr, "Failed to encode %s: %s\n", name,
                        dcerpc_get_error(dce));
                ret = -1;
        } else {
                if (banner) {
                        printf("%s\n", output_encoding == ENCODING_JSON ?
                               "JSON:" : "YAML:\n---");
                }
                printf("%.*s\n", (int)out.offset, out.buf);
        }
        dcerpc_free_iovec(&out);
        dcerpc_free_pdu(dce, pdu);
        return ret;
}

static struct dcerpc_procedure *
find_proc(struct dcerpc_procedure *procs, const char *yaml)
{
        size_t len;

        /* the key on the first line that is not blank or a # comment */
        while (*yaml) {
                yaml += strspn(yaml, " \t\r");
                if (*yaml != '\n' && *yaml != '#') {
                        break;
                }
                yaml += strcspn(yaml, "\n");
                if (*yaml == '\n') {
                        yaml++;
                }
        }
        len = strcspn(yaml, ":\n");
        for (; procs->name; procs++) {
                const char *dot = strchr(procs->name, '.');

                if ((strlen(procs->name) == len &&
                     !strncmp(procs->name, yaml, len)) ||
                    (dot && strlen(dot + 1) == len &&
                     !strncmp(dot + 1, yaml, len))) {
                        return procs;
                }
        }
        fprintf(stderr, "Could not find a procedure with the name %.*s\n",
                (int)len, yaml);
        return NULL;
}

/*
 * Show the program and procedure of a call with their names in its RPC
 * header, as "800001 (srvsvc)"
 */
static void set_header_names(const struct program *prog,
                             const struct dcerpc_procedure *proc)
{
        static struct dcerpc_uint32_pretty_printer_bitfield prog_name[2];
        static struct dcerpc_uint32_pretty_printer_bitfield proc_name[2];
        static char prog_text[80], proc_text[80];
        const char *dot = strchr(proc->name, '.');

        if (dot == NULL) {
                return;
        }
        /* "<interface>.<procedure>" */
        snprintf(prog_text, sizeof(prog_text), "%u (%.*s)", prog->program,
                 (int)(dot - proc->name), proc->name);
        snprintf(proc_text, sizeof(proc_text), "%d (%s)", proc->opnum,
                 dot + 1);
        prog_name[0].name = prog_text;
        prog_name[0].mask = UINT32_MAX;
        prog_name[0].value = prog->program;
        proc_name[0].name = proc_text;
        proc_name[0].mask = UINT32_MAX;
        proc_name[0].value = (uint32_t)proc->opnum;
        oncrpc_prog_names.bitfields = prog_name;
        oncrpc_proc_names.bitfields = proc_name;
}

/*
 * One call: the request YAML to XDR after the call header, and the reply
 * XDR, after its header, printed. Returns 9 for a bad request, 10 if the
 * call fails.
 */
static int call(struct dcerpc_context *dce, int fd,
                const struct program *prog, uint32_t xid, char *yaml)
{
        struct oncrpc_rpc_msg msg = {0}, rmsg = {0};
        struct dcerpc_iovec in, out = {0};
        struct dcerpc_procedure *proc;
        struct dcerpc_pdu *req_pdu = NULL, *pdu = NULL, *rep_pdu = NULL;
        void *req, *rep;
        uint8_t *buf = NULL;
        size_t len, hlen;
        int ret = 10, accepted;

        proc = find_proc(prog->procs, yaml);
        if (proc == NULL) {
                return 9;
        }

        req_pdu = dcerpc_allocate_pdu(dce, DCERPC_DECODE | ENCODING_YAML,
                                      proc->req_size);
        if (req_pdu == NULL) {
                goto out;
        }
        req = dcerpc_get_pdu_payload(req_pdu);
        in = (struct dcerpc_iovec){
                .buf = (uint8_t *)yaml,
                .max_offset = strlen(yaml) + 1,
        };
        if (dcerpc_do_coder(proc->name, dce, req_pdu, &in, req,
                            proc->req_coder)) {
                fprintf(stderr, "Failed to decode the request from YAML: "
                        "%s\n", dcerpc_get_error(dce));
                ret = 9;
                goto out;
        }

        set_header_names(prog, proc);
        msg.xid = xid;
        msg.type = ONCRPC_CALL;
        msg.cbody.rpcvers = RPC_VERSION;
        msg.cbody.prog = prog->program;
        msg.cbody.vers = prog->interface->vers;
        msg.cbody.proc = proc->opnum;
        msg.cbody.cred.flavor = ONCRPC_AUTH_NONE;
        msg.cbody.verf.flavor = ONCRPC_AUTH_NONE;
        pdu = dcerpc_allocate_pdu(dce, DCERPC_ENCODE | ENCODING_XDR,
                                  proc->req_size);
        if (pdu == NULL ||
            dcerpc_do_coder("ONC-RPC", dce, pdu, &out, &msg,
                            oncrpc_rpc_msg_coder)) {
                fprintf(stderr, "Failed to encode the call: %s\n",
                        dcerpc_get_error(dce));
                goto out;
        }
        hlen = out.offset;
        if (dcerpc_do_coder(proc->name, dce, pdu, &out, req,
                            proc->req_coder)) {
                fprintf(stderr, "Failed to encode the call: %s\n",
                        dcerpc_get_error(dce));
                goto out;
        }
        if (show_hex) {
                if (show_header) {
                        print_hex("XDR call header", out.buf, hlen, 0);
                }
                print_hex("XDR call", out.buf + hlen, out.offset - hlen,
                          show_header ? hlen : 0);
        }
        if (show_header &&
            (print_obj(dce, "ONC-RPC", &msg, sizeof(msg), NULL,
                       oncrpc_rpc_msg_coder, 1) ||
             print_obj(dce, proc->name, req, proc->req_size, NULL,
                       proc->req_coder, 0))) {
                goto out;
        }
        if (send_record(fd, out.buf, out.offset)) {
                fprintf(stderr, "Failed to send the call: %s\n",
                        strerror(errno));
                goto out;
        }

        buf = recv_record(fd, &len);
        if (buf == NULL) {
                fprintf(stderr, "Failed to read the reply\n");
                goto out;
        }
        rep_pdu = dcerpc_allocate_pdu(dce, DCERPC_DECODE | ENCODING_XDR,
                                      proc->rep_size);
        if (rep_pdu == NULL) {
                goto out;
        }
        dcerpc_set_request(rep_pdu, req);
        in = (struct dcerpc_iovec){ .buf = buf, .max_offset = len };
        if (dcerpc_do_coder("ONC-RPC", dce, rep_pdu, &in, &rmsg,
                            oncrpc_rpc_msg_coder)) {
                fprintf(stderr, "Failed to decode the reply header: %s\n",
                        dcerpc_get_error(dce));
                if (show_hex) {
                        print_hex("XDR reply", buf, len, 0);
                }
                goto out;
        }
        hlen = in.offset;
        accepted = rmsg.xid == xid && rmsg.type == ONCRPC_REPLY &&
                rmsg.rbody.stat == ONCRPC_MSG_ACCEPTED &&
                rmsg.rbody.areply.stat == ONCRPC_SUCCESS;
        if (show_hex) {
                if (show_header || !accepted) {
                        print_hex("XDR reply header", buf, hlen, 0);
                }
                if (accepted) {
                        print_hex("XDR reply", buf + hlen, len - hlen,
                                  show_header ? hlen : 0);
                }
        }
        if (show_header &&
            print_obj(dce, "ONC-RPC", &rmsg, sizeof(rmsg), req,
                      oncrpc_rpc_msg_coder, 1)) {
                goto out;
        }
        if (rmsg.xid != xid || rmsg.type != ONCRPC_REPLY) {
                fprintf(stderr, "Reply xid 0x%08x type %u, expected "
                        "a reply to 0x%08x\n", rmsg.xid, rmsg.type, xid);
                goto out;
        }
        if (!accepted) {
                fprintf(stderr, "The call failed\n");
                if (!show_header) {
                        print_obj(dce, "ONC-RPC", &rmsg, sizeof(rmsg), req,
                                  oncrpc_rpc_msg_coder, 1);
                }
                goto out;
        }
        rep = dcerpc_get_pdu_payload(rep_pdu);
        if (dcerpc_do_coder(proc->name, dce, rep_pdu, &in, rep,
                            proc->rep_coder)) {
                fprintf(stderr, "Failed to decode the reply: %s\n",
                        dcerpc_get_error(dce));
                goto out;
        }
        if (in.offset != len) {
                fprintf(stderr, "%zu bytes after the reply\n",
                        len - (size_t)in.offset);
                goto out;
        }
        if (print_obj(dce, proc->name, rep, proc->rep_size, req,
                      proc->rep_coder, !show_header) == 0) {
                ret = 0;
        }

 out:
        free(buf);
        dcerpc_free_iovec(&out);
        if (rep_pdu) {
                dcerpc_free_pdu(dce, rep_pdu);
        }
        if (pdu) {
                dcerpc_free_pdu(dce, pdu);
        }
        if (req_pdu) {
                dcerpc_free_pdu(dce, req_pdu);
        }
        return ret;
}

/*
 * Split the input in place into requests, at lines consisting of only
 * "---". Returns the number of requests.
 */
static int split_requests(char *text, char **reqs)
{
        char *start = text, *line = text, *eol;
        int count = 0, sep, last;

        for (;;) {
                eol = line + strcspn(line, "\n");
                last = *eol == '\0';
                sep = !strncmp(line, "---", 3) &&
                        (line + 3 == eol ||
                         (line[3] == '\r' && line + 4 == eol));
                if (sep || last) {
                        if (sep) {
                                *line = '\0';
                        }
                        if (start[strspn(start, " \t\r\n")] != '\0') {
                                if (count == MAX_REQUESTS) {
                                        fprintf(stderr, "Too many requests "
                                                "(max %d)\n", MAX_REQUESTS);
                                        exit(9);
                                }
                                reqs[count++] = start;
                        }
                        start = eol + 1;
                }
                if (last) {
                        return count;
                }
                line = eol + 1;
        }
}

/*
 * Call a procedure of the portmapper. Returns the pdu that holds the reply,
 * or NULL if there is none.
 */
static struct dcerpc_pdu *pmap_call(struct dcerpc_context *dce, int fd,
                                    uint32_t vers,
                                    struct dcerpc_procedure *proc, int opnum,
                                    void *req)
{
        struct oncrpc_rpc_msg msg = {0}, rmsg = {0};
        struct dcerpc_iovec in = {0}, out = {0};
        struct dcerpc_pdu *pdu, *rep_pdu = NULL;
        uint8_t *buf = NULL;
        size_t len;
        int ok = 0;

        while (proc->opnum != opnum) {
                proc++;
        }
        msg.xid = (uint32_t)time(NULL);
        msg.type = ONCRPC_CALL;
        msg.cbody.rpcvers = RPC_VERSION;
        msg.cbody.prog = pmap2_PROGRAM;
        msg.cbody.vers = vers;
        msg.cbody.proc = opnum;
        pdu = dcerpc_allocate_pdu(dce, DCERPC_ENCODE | ENCODING_XDR,
                                  proc->req_size);
        if (pdu == NULL ||
            dcerpc_do_coder("ONC-RPC", dce, pdu, &out, &msg,
                            oncrpc_rpc_msg_coder) ||
            dcerpc_do_coder(proc->name, dce, pdu, &out, req,
                            proc->req_coder) ||
            send_record(fd, out.buf, out.offset)) {
                goto out;
        }
        buf = recv_record(fd, &len);
        rep_pdu = dcerpc_allocate_pdu(dce, DCERPC_DECODE | ENCODING_XDR,
                                      proc->rep_size);
        if (buf == NULL || rep_pdu == NULL) {
                goto out;
        }
        in.buf = buf;
        in.max_offset = len;
        ok = dcerpc_do_coder("ONC-RPC", dce, rep_pdu, &in, &rmsg,
                             oncrpc_rpc_msg_coder) == 0 &&
                rmsg.xid == msg.xid && rmsg.type == ONCRPC_REPLY &&
                rmsg.rbody.stat == ONCRPC_MSG_ACCEPTED &&
                rmsg.rbody.areply.stat == ONCRPC_SUCCESS &&
                dcerpc_do_coder(proc->name, dce, rep_pdu, &in,
                                dcerpc_get_pdu_payload(rep_pdu),
                                proc->rep_coder) == 0;
 out:
        free(buf);
        dcerpc_free_iovec(&out);
        if (pdu) {
                dcerpc_free_pdu(dce, pdu);
        }
        if (rep_pdu && !ok) {
                dcerpc_free_pdu(dce, rep_pdu);
                rep_pdu = NULL;
        }
        return rep_pdu;
}

/*
 * Ask the portmapper on fd for the TCP port of a program. Returns 0 if the
 * program is not registered, -1 if there is no answer.
 */
static int pmap_getport(struct dcerpc_context *dce, int fd, int family,
                        const struct program *prog)
{
        struct pmap2_GETPORT_req req2 = {
                .mapping = {
                        .prog = prog->program,
                        .vers = prog->interface->vers,
                        .prot = PMAP2_IPPROTO_TCP,
                },
        };
        struct pmap3_GETADDR_req req3 = {
                .rpcb = {
                        .r_prog = prog->program,
                        .r_vers = prog->interface->vers,
                        .r_netid = "tcp6", .r_addr = "", .r_owner = "",
                },
        };
        struct dcerpc_pdu *pdu;
        unsigned int hi, lo;
        const char *p;
        int port = -1;

        /* Version 2 is the one every portmapper has, but it is IPv4 only */
        if (family == AF_INET) {
                pdu = pmap_call(dce, fd, pmap2_interface.vers, pmap2_procs,
                                PMAP2_GETPORT, &req2);
                if (pdu) {
                        struct pmap2_GETPORT_rep *rep =
                                dcerpc_get_pdu_payload(pdu);

                        port = rep->port <= 65535 ? (int)rep->port : -1;
                }
        } else {
                pdu = pmap_call(dce, fd, pmap3_interface.vers, pmap3_procs,
                                PMAP3_GETADDR, &req3);
                if (pdu) {
                        struct pmap3_GETADDR_rep *rep =
                                dcerpc_get_pdu_payload(pdu);

                        /* "<address>.<port / 256>.<port % 256>", or "" */
                        p = rep->addr ? strrchr(rep->addr, '.') : NULL;
                        while (p && p > rep->addr && *--p != '.') {
                        }
                        if (rep->addr == NULL || *rep->addr == '\0') {
                                port = 0;
                        } else if (p && sscanf(p, ".%u.%u", &hi, &lo) == 2 &&
                                   hi < 256 && lo < 256) {
                                port = (int)(hi << 8 | lo);
                        }
                }
        }
        if (pdu) {
                dcerpc_free_pdu(dce, pdu);
        }
        return port;
}

/*
 * Connect to the program on host. If port is NULL the portmapper at each
 * address of the host is asked for it, until one knows the program.
 */
static int connect_program(struct dcerpc_context *dce, const char *host,
                           const char *port, const struct program *prog)
{
        struct addrinfo hints = {
                .ai_family = AF_UNSPEC,
                .ai_socktype = SOCK_STREAM,
        };
        const char *first = port ? port : RPC_PORT;
        struct addrinfo *ai, *a;
        char error[256] = "";
        int fd = -1;
        int ret;

        ret = getaddrinfo(host, first, &hints, &ai);
        if (ret) {
                fprintf(stderr, "Failed to resolve %s: %s\n", host,
                        gai_strerror(ret));
                return -1;
        }
        for (a = ai; a; a = a->ai_next) {
                fd = connect_addr(a);
                if (fd == -1) {
                        /* what a portmapper said is worth more than this */
                        if (error[0] == '\0') {
                                snprintf(error, sizeof(error), "Failed to "
                                         "connect to %s port %s: %s", host,
                                         first, strerror(errno));
                        }
                        continue;
                }
                if (port) {
                        break;
                }

                ret = pmap_getport(dce, fd, a->ai_family, prog);
                close(fd);
                fd = -1;
                if (ret <= 0) {
                        snprintf(error, sizeof(error), ret ?
                                 "No answer from the portmapper on %s for "
                                 "program %u version %u" :
                                 "The portmapper on %s has no program %u "
                                 "version %u over TCP", host, prog->program,
                                 prog->interface->vers);
                        continue;
                }
                if (a->ai_family == AF_INET6) {
                        ((struct sockaddr_in6 *)a->ai_addr)->sin6_port =
                                htons((uint16_t)ret);
                } else {
                        ((struct sockaddr_in *)a->ai_addr)->sin_port =
                                htons((uint16_t)ret);
                }
                fd = connect_addr(a);
                if (fd != -1) {
                        break;
                }
                snprintf(error, sizeof(error), "Failed to connect to %s port "
                         "%d, from the portmapper: %s", host, ret,
                         strerror(errno));
        }
        freeaddrinfo(ai);
        if (fd == -1) {
                fprintf(stderr, "%s\n", error);
        }
        return fd;
}

int main(int argc, char *argv[])
{
        static char text[65536];
        char *reqs[MAX_REQUESTS];
        char *host, *port, *program, *version, *end;
        const struct program *prog = NULL;
        struct dcerpc_context *dce;
        uint32_t prognum, xid;
        unsigned long vers;
        size_t i;
        ssize_t n;
        int argi = 1, fd, count, ret = 0;

        while (argi < argc && argv[argi][0] == '-') {
                if (!strcmp(argv[argi], "-j") ||
                    !strcmp(argv[argi], "--json")) {
                        output_encoding = ENCODING_JSON;
                } else if (!strcmp(argv[argi], "-H") ||
                           !strcmp(argv[argi], "--header")) {
                        show_header = 1;
                } else if (!strcmp(argv[argi], "-x") ||
                           !strcmp(argv[argi], "--hex")) {
                        show_hex = 1;
                } else if (!strcmp(argv[argi], "-h") ||
                           !strcmp(argv[argi], "--help")) {
                        usage(0);
                } else {
                        fprintf(stderr, "Unknown option: %s\n", argv[argi]);
                        usage(1);
                }
                argi++;
        }
        if (argi >= argc || argc - argi > 2) {
                usage(1);
        }
        if (parse_url(argv[argi], &host, &port, &program, &version)) {
                fprintf(stderr, "Bad URL. Use rpc://<host>[:<port>]/"
                        "<program>/<version>\n");
                exit(9);
        }
        if (resolve_program(program, &prognum)) {
                fprintf(stderr, "Unknown program %s\n", program);
                exit(9);
        }
        errno = 0;
        vers = strtoul(version, &end, 0);
        if (errno || *end || vers > UINT16_MAX) {
                fprintf(stderr, "Bad program version %s\n", version);
                exit(9);
        }
        for (i = 0; i < sizeof(programs) / sizeof(programs[0]); i++) {
                if (programs[i].program == prognum &&
                    programs[i].interface->vers == vers) {
                        prog = &programs[i];
                }
        }
        if (prog == NULL) {
                fprintf(stderr, "No coder for program %u version %lu\n",
                        prognum, vers);
                exit(9);
        }

        if (argi + 1 < argc) {
                fd = open(argv[argi + 1], O_RDONLY);
                if (fd == -1) {
                        fprintf(stderr, "Failed to open %s: %s\n",
                                argv[argi + 1], strerror(errno));
                        exit(9);
                }
        } else {
                fd = 0;
        }
        n = read(fd, text, sizeof(text) - 1);
        if (fd) {
                close(fd);
        }
        if (n < 0) {
                fprintf(stderr, "Failed to read the requests\n");
                exit(9);
        }
        text[n] = '\0';
        count = split_requests(text, reqs);
        if (count == 0) {
                fprintf(stderr, "No requests found\n");
                exit(9);
        }

        dce = dcerpc_create_context(NULL);
        if (dce == NULL) {
                fprintf(stderr, "Failed to create a dcerpc context\n");
                exit(10);
        }
        /* The portmapper itself is always on the same port */
        if (port == NULL && prognum == pmap2_PROGRAM) {
                port = RPC_PORT;
        }
        fd = connect_program(dce, host, port, prog);
        if (fd == -1) {
                exit(10);
        }

        xid = (uint32_t)time(NULL) ^ (uint32_t)getpid() << 16;
        for (i = 0; i < (size_t)count && ret == 0; i++) {
                ret = call(dce, fd, prog, xid++, reqs[i]);
        }

        close(fd);
        dcerpc_destroy_context(dce);
        return ret;
}
