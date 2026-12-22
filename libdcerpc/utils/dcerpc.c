/* -*-  mode:c; tab-width:8; c-basic-offset:8; indent-tabs-mode:nil;  -*- */
/*
   Copyright (C) 2020 by Ronnie Sahlberg <ronniesahlberg@gmail.com>

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dlfcn.h>
#include <inttypes.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#include <smb2/smb2.h>
#include <smb2/libsmb2.h>
#include <smb2/libsmb2-raw.h>
#include <dcerpc/dcerpc.h>
#include <dcerpc/srvsvc.h>

#ifndef discard_const
#define discard_const(ptr) ((void *)((intptr_t)(ptr)))
#endif

#ifndef DCERPC_CODER_DIR
#define DCERPC_CODER_DIR "/usr/local/lib/libdcerpc/coders"
#endif

int is_finished;
struct dcerpc_service *service;

/* Response encoding: YAML (default) or JSON via -j/--json */
enum dcerpc_encoding output_encoding = ENCODING_YAML;
int show_hex;

int idx;
int num_ops;
struct opdata {
        uint8_t buf[65536];             /* the request YAML */
        struct dcerpc_iovec iov;        /* decodes the request from buf */
        struct dcerpc_iovec rep;        /* the response, growable */
};
#define MAXOPDATA 64
struct opdata opdata[MAXOPDATA];

struct rpc_cb_data {
        struct dcerpc_procedure *proc;
        void *req;
        struct dcerpc_pdu *req_pdu;
        void *rep;
        struct dcerpc_pdu *rep_pdu;
};

int usage(int status)
{
        fprintf(stderr, "Usage:\n"
                "dcerpc [-j|--json] [-x|--hex] [-c|--coder <file.so>] <url> [request.yaml]\n\n"
                "  -j, --json          Encode responses as JSON instead of YAML\n"
                "  -x, --hex           Also show the NDR of each request and\n"
                "                      response, as od -A x -t x1z does\n"
                "  -c, --coder <file>  Load an IDL-generated coder shared object\n"
                "                      (e.g. axpy_coder.so). The service name is\n"
                "                      the file name without \"_coder.so\" and the\n"
                "                      object must export <name>_interface and\n"
                "                      <name>_procs.\n\n"
                "A service that is neither built in nor loaded with -c is\n"
                "loaded from " DCERPC_CODER_DIR "/<service-name>.so.\n\n"
                "URL format: "
                "smb://[<domain;][<username>@]<host>[:<port>]/IPC$/<service-name>\n"
                "or, for DCE/RPC over TCP: "
                "tcp://[<realm;][<username>@]<host>[:<port>]/<service-name>\n"
                "                          "
                "[?sign|seal][&target=<spn>][&ndr32|ndr64][&timeout=<s>]\n"
                "Over TCP the only authentication is Kerberos, with sign or "
                "seal.\n"
                "Without either the client is anonymous. NTLM is not "
                "supported.\n"
                "The service name is that of the interface, e.g. srvsvc, "
                "lsa or epm.\n"
                "Request file is YAML (or stdin if omitted). Multiple requests\n"
                "in one file are separated by a line consisting of only ---.\n");
        exit(status);
}

/*
 * Look up a scalar field "name" in a response encoded as YAML or JSON.
 * YAML:  "name: value" (optional list prefix "- ")
 * JSON:  "\"name\": value" or "\"name\": \"value\""
 * Returns a newly allocated string with the value, or NULL if not found.
 * Nested keys with an empty value after the colon are skipped.
 */
static char *
lookup_response_field(const char *text, const char *name)
{
        const char *p = text;
        size_t name_len = strlen(name);

        while (*p) {
                const char *line = p;
                const char *eol;
                const char *colon;
                const char *key;
                const char *val;
                size_t key_len, val_len;

                eol = strchr(p, '\n');
                if (eol == NULL) {
                        eol = p + strlen(p);
                }

                while (line < eol && (*line == ' ' || *line == '\t')) {
                        line++;
                }
                /* optional YAML list prefix */
                if (line + 1 < eol && line[0] == '-' && line[1] == ' ') {
                        line += 2;
                        while (line < eol && *line == ' ') {
                                line++;
                        }
                }
                /* optional trailing comma from JSON */
                /* handled when trimming the value below */

                colon = memchr(line, ':', eol - line);
                if (colon && colon > line) {
                        key = line;
                        key_len = (size_t)(colon - line);
                        /* JSON keys are quoted: "name" */
                        if (key_len >= 2 && key[0] == '"' &&
                            key[key_len - 1] == '"') {
                                key++;
                                key_len -= 2;
                        }
                        if (key_len == name_len && !memcmp(key, name, key_len)) {
                                val = colon + 1;
                                while (val < eol && *val == ' ') {
                                        val++;
                                }
                                val_len = (size_t)(eol - val);
                                while (val_len > 0 &&
                                       (val[val_len - 1] == '\r' ||
                                        val[val_len - 1] == ' ' ||
                                        val[val_len - 1] == ',')) {
                                        val_len--;
                                }
                                /* JSON string value: strip surrounding quotes */
                                if (val_len >= 2 && val[0] == '"' &&
                                    val[val_len - 1] == '"') {
                                        val++;
                                        val_len -= 2;
                                }
                                if (val_len > 0) {
                                        char *ret = malloc(val_len + 1);

                                        if (ret == NULL) {
                                                return NULL;
                                        }
                                        memcpy(ret, val, val_len);
                                        ret[val_len] = '\0';
                                        return ret;
                                }
                        }
                }

                if (*eol == '\0') {
                        break;
                }
                p = eol + 1;
        }

        return NULL;
}

/*
 * Parse a placeholder body as either "name" or "name:-N".
 * @name@        -> field name, 1 step back (previous reply)
 * @name:-N@     -> field name, N steps back (N >= 1)
 *
 * Returns 0 on success, -1 if the body is not a valid placeholder form.
 */
static int
parse_placeholder(const char *body, size_t body_len,
                  char *name, size_t name_size, int *steps_back)
{
        size_t i, j, name_len;
        int n;
        int all_digits;

        if (body_len == 0 || body_len >= name_size) {
                return -1;
        }

        /* Default: previous reply */
        *steps_back = 1;
        name_len = body_len;

        /*
         * Optional relative form: name:-N  (N is a positive decimal integer).
         * Find ":-" followed only by digits through the end of the body.
         */
        for (i = 0; i + 2 < body_len; i++) {
                if (body[i] != ':' || body[i + 1] != '-') {
                        continue;
                }
                if (i == 0) {
                        /* empty field name before ":-" */
                        return -1;
                }
                all_digits = 1;
                for (j = i + 2; j < body_len; j++) {
                        if (body[j] < '0' || body[j] > '9') {
                                all_digits = 0;
                                break;
                        }
                }
                if (!all_digits || i + 2 >= body_len) {
                        /*
                         * Not the relative-index form (e.g. a name that
                         * happens to contain ":-"); keep scanning.
                         */
                        continue;
                }
                name_len = i;
                n = 0;
                for (j = i + 2; j < body_len; j++) {
                        n = n * 10 + (body[j] - '0');
                        if (n > MAXOPDATA) {
                                return -1;
                        }
                }
                if (n < 1) {
                        return -1;
                }
                *steps_back = n;
                break;
        }

        memcpy(name, body, name_len);
        name[name_len] = '\0';
        return 0;
}

/*
 * Replace placeholders in the request YAML with scalar values from earlier
 * response YAMLs:
 *   @name@      - value of "name" from the previous reply (idx - 1)
 *   @name:-n@   - value of "name" from the reply n steps back (idx - n)
 *
 * cur_idx is the index of the request being prepared; responses for
 * completed ops 0 .. cur_idx-1 live in opdata[].rep.
 */
static int
apply_response_substitutions(struct opdata *req, int cur_idx)
{
        uint8_t tmp[sizeof(req->buf)];
        size_t out_len = 0;
        const char *src = (const char *)req->buf;
        const char *at1, *at2;

        while ((at1 = strchr(src, '@')) != NULL) {
                size_t body_len, value_len, chunk;
                char name[256];
                char *value;
                int steps_back;
                int src_idx;
                const char *yaml;

                at2 = strchr(at1 + 1, '@');
                if (at2 == NULL) {
                        break;
                }

                body_len = (size_t)(at2 - (at1 + 1));
                if (body_len == 0 || body_len >= sizeof(name) ||
                    memchr(at1 + 1, '\n', body_len) != NULL) {
                        /* Not a valid placeholder; copy through first '@' */
                        chunk = (size_t)(at1 - src) + 1;
                        if (out_len + chunk >= sizeof(tmp)) {
                                printf("YAML too large after substitution\n");
                                return -1;
                        }
                        memcpy(tmp + out_len, src, chunk);
                        out_len += chunk;
                        src = at1 + 1;
                        continue;
                }
                if (parse_placeholder(at1 + 1, body_len, name, sizeof(name),
                                       &steps_back)) {
                        printf("Invalid placeholder @%.*s@\n",
                               (int)body_len, at1 + 1);
                        return -1;
                }

                chunk = (size_t)(at1 - src);
                if (out_len + chunk >= sizeof(tmp)) {
                        printf("YAML too large after substitution\n");
                        return -1;
                }
                memcpy(tmp + out_len, src, chunk);
                out_len += chunk;

                if (steps_back > cur_idx) {
                        printf("No response %d steps back for @%s@ "
                               "(only %d previous response%s)\n",
                               steps_back, name, cur_idx,
                               cur_idx == 1 ? "" : "s");
                        return -1;
                }
                src_idx = cur_idx - steps_back;
                yaml = (const char *)opdata[src_idx].rep.buf;

                value = lookup_response_field(yaml, name);
                if (value == NULL) {
                        if (steps_back == 1) {
                                printf("No value for @%s@ in previous "
                                       "response\n", name);
                        } else {
                                printf("No value for @%s:-%d@ in response "
                                       "%d steps back\n",
                                       name, steps_back, steps_back);
                        }
                        return -1;
                }
                value_len = strlen(value);
                if (out_len + value_len >= sizeof(tmp)) {
                        free(value);
                        printf("YAML too large after substitution\n");
                        return -1;
                }
                memcpy(tmp + out_len, value, value_len);
                out_len += value_len;
                free(value);

                src = at2 + 1;
        }

        {
                size_t chunk = strlen(src);

                if (out_len + chunk >= sizeof(tmp)) {
                        printf("YAML too large after substitution\n");
                        return -1;
                }
                memcpy(tmp + out_len, src, chunk);
                out_len += chunk;
        }
        tmp[out_len] = '\0';

        memcpy(req->buf, tmp, out_len + 1);
        return 0;
}

static int
load_coder(const char *path)
{
        void *handle;
        const char *base;
        char name[256];
        char sym[300];
        size_t len;
        p_syntax_id_t *interface;
        struct dcerpc_procedure *procs;
        int ret;

        base = strrchr(path, '/');
        base = base ? base + 1 : path;
        len = strlen(base);
        if (len > 3 && !strcmp(base + len - 3, ".so")) {
                len -= 3;
        }
        if (len > 6 && !strncmp(base + len - 6, "_coder", 6)) {
                len -= 6;
        }
        if (len == 0 || len >= sizeof(name)) {
                fprintf(stderr, "Can not derive service name from %s\n",
                        path);
                return -1;
        }
        memcpy(name, base, len);
        name[len] = '\0';

        /* dlopen() only searches the library path unless there is a '/' */
        if (strchr(path, '/') == NULL) {
                char local[4096];

                snprintf(local, sizeof(local), "./%s", path);
                handle = dlopen(local, RTLD_NOW);
        } else {
                handle = dlopen(path, RTLD_NOW);
        }
        if (handle == NULL) {
                fprintf(stderr, "Failed to load coder %s: %s\n",
                        path, dlerror());
                return -1;
        }

        snprintf(sym, sizeof(sym), "%s_interface", name);
        interface = dlsym(handle, sym);
        if (interface == NULL) {
                fprintf(stderr, "Coder %s has no symbol %s\n", path, sym);
                dlclose(handle);
                return -1;
        }
        snprintf(sym, sizeof(sym), "%s_procs", name);
        procs = dlsym(handle, sym);
        if (procs == NULL) {
                fprintf(stderr, "Coder %s has no symbol %s\n", path, sym);
                dlclose(handle);
                return -1;
        }

        ret = dcerpc_register_coder(name, interface, procs);
        if (ret) {
                fprintf(stderr, "Failed to register service %s: %s\n",
                        name, strerror(-ret));
                dlclose(handle);
                return -1;
        }
        return 0;
}

static struct dcerpc_service *
find_service(const char *name)
{
        struct dcerpc_service *s;

        for (s = dcerpc_services; s; s = s->next) {
                if (!strcmp(s->name, name)) {
                        return s;
                }
        }
        return NULL;
}

/*
 * Services have the name of their interface, since a pipe can have several,
 * as lsarpc has lsa and dssetup. The names of these pipes are accepted too.
 */
static struct dcerpc_service *
find_service_alias(const char *name)
{
        if (!strcmp(name, "lsarpc")) {
                return find_service("lsa");
        }
        if (!strcmp(name, "epmapper")) {
                return find_service("epm");
        }
        return NULL;
}

/* The coder for service name installed as DCERPC_CODER_DIR/<name>.so */
static struct dcerpc_service *
load_installed_coder(const char *name)
{
        char path[4096];

        if (name[0] == '\0' || strchr(name, '/')) {
                return NULL;
        }
        snprintf(path, sizeof(path), "%s/%s.so", DCERPC_CODER_DIR, name);
        if (access(path, F_OK)) {
                return NULL;
        }
        if (load_coder(path)) {
                exit(9);
        }
        return find_service(name);
}

/* The NDR stub of a request or a response, as od -A x -t x1z prints it */
static void stub_cb(struct dcerpc_context *dce, int reply,
                    const uint8_t *buf, size_t len, void *private_data)
{
        size_t i, j;

        printf("NDR %s:\n", reply ? "response" : "request");
        for (i = 0; i < len; i += 16) {
                printf("%06zx", i);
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
        printf("%06zx\n\n", len);
}

void do_request(struct dcerpc_context *dce);

void si_cb(struct dcerpc_context *dce, int status,
                void *command_data, void *cb_data)
{
        struct rpc_cb_data *rpc_cb_data = cb_data;

        if (command_data == NULL) {
                printf("No Response pdu (status=%d) %s\n",
                       status, dcerpc_get_error(dce));
                exit(10);
        }
        
        if (output_encoding == ENCODING_JSON) {
                printf("JSON:\n");
        } else {
                printf("YAML:\n");
                printf("---\n");
        }
        rpc_cb_data->rep = command_data;
        rpc_cb_data->rep_pdu = dcerpc_allocate_pdu(dce, DCERPC_ENCODE | output_encoding, rpc_cb_data->proc->rep_size);
        if (rpc_cb_data->rep_pdu == NULL) {
                printf("failed to allocate Response pdu\n");
                exit(10);
        }
        
        /* We might need to reference req from the reply */
        dcerpc_set_request(rpc_cb_data->rep_pdu, rpc_cb_data->req);
        /* Kept for @name@ lookups by the requests that follow */
        if (dcerpc_do_coder(rpc_cb_data->proc->name, dce, rpc_cb_data->rep_pdu,
                            &opdata[idx].rep,
                            rpc_cb_data->rep, rpc_cb_data->proc->rep_coder)) {
                printf("Failed to encode REP as %s: %s\n",
                       output_encoding == ENCODING_JSON ? "JSON" : "YAML",
                       dcerpc_get_error(dce));
                exit(10);
        }
        printf("%s\n", opdata[idx].rep.buf);

        
        free(rpc_cb_data->req);
        dcerpc_free_pdu(dce, rpc_cb_data->req_pdu);
        dcerpc_free_data(dce, rpc_cb_data->rep);
        dcerpc_free_pdu(dce, rpc_cb_data->rep_pdu);
        
        free(rpc_cb_data);

        idx++;
        if (idx < num_ops) {
                do_request(dce);
        } else {
                is_finished = 1;
        }
}

void do_request(struct dcerpc_context *dce)
{
        int i;
        char *name, *end;
        size_t len;
        struct rpc_cb_data *rpc_cb_data;

        /*
         * If this is not the first request in the chain, replace any
         * @field@ / @field:-n@ placeholders with values from earlier
         * response YAMLs (still held in opdata[0 .. idx-1] after si_cb
         * encoded them).
         */
        if (idx > 0) {
                if (apply_response_substitutions(&opdata[idx], idx)) {
                        exit(9);
                }
        }

        rpc_cb_data = calloc(1, sizeof(*rpc_cb_data));
        if (rpc_cb_data == NULL) {
                printf("Failed to allocate rpc_cb_data structure\n");
                exit(9);
        }
        
        opdata[idx].iov = (struct dcerpc_iovec){
                .buf = opdata[idx].buf,
                .max_offset = sizeof(opdata[idx].buf),
        };

        /*
         * Find the name of the procedure: the key on the first line that is
         * neither blank nor a # comment (the YAML decoder skips those too).
         */
        name = (char *)opdata[idx].iov.buf;
        end = name + opdata[idx].iov.max_offset;
        while (name < end && *name != '\0') {
                char *p = name;

                while (p < end && (*p == ' ' || *p == '\t' || *p == '\r')) {
                        p++;
                }
                if (p < end && (*p == '\n' || *p == '#')) {
                        while (p < end && *p != '\n' && *p != '\0') {
                                p++;
                        }
                        name = p < end && *p == '\n' ? p + 1 : p;
                        continue;
                }
                name = p;
                break;
        }
        len = 0;
        while (name + len < end && name[len] != ':' && name[len] != '\n' &&
               name[len] != '\0') {
                len++;
        }
        for (i = 0; service->procs[i].name; i++) {
                const char *pname = service->procs[i].name;
                const char *dot = strchr(pname, '.');

                if ((strlen(pname) == len && !strncmp(name, pname, len)) ||
                    (dot && strlen(dot + 1) == len &&
                     !strncmp(name, dot + 1, len))) {
                        rpc_cb_data->proc = &service->procs[i];
                        break;
                }
        }

        if (rpc_cb_data->proc == NULL) {
                printf("Could not find a procedure with the name %.*s\n",
                       (int)len, name);
                exit(9);
        }

        rpc_cb_data->req = calloc(1, rpc_cb_data->proc->req_size);
        if (rpc_cb_data->req == NULL) {
                printf("failed to allocate Request structure\n");
                exit(10);
        }

        rpc_cb_data->req_pdu = dcerpc_allocate_pdu(dce, DCERPC_DECODE | ENCODING_YAML, rpc_cb_data->proc->req_size);
        if (rpc_cb_data->req_pdu == NULL) {
                printf("Failed to allocate request PDU\n");
                exit(9);
        }
        if (dcerpc_do_coder(rpc_cb_data->proc->name, dce, rpc_cb_data->req_pdu,
                            &opdata[idx].iov,
                            rpc_cb_data->req, rpc_cb_data->proc->req_coder)) {
                printf("Failed to decode REQ from YAML\n");
                exit(9);
        }

        if (dcerpc_call_async(dce,
                              rpc_cb_data->proc->opnum,
                              rpc_cb_data->proc->req_coder, rpc_cb_data->req,
                              rpc_cb_data->proc->rep_coder, rpc_cb_data->proc->rep_size,
                              si_cb, rpc_cb_data) != 0) {
                printf("dcerpc_call_async failed with %s\n",
                       dcerpc_get_error(dce));
                exit(10);
        }
}

static const char *service_name;

void co_cb(struct dcerpc_context *dce, int status,
           void *command_data, void *cb_data)
{
        if (status != SMB2_STATUS_SUCCESS) {
                printf("failed to connect to %s (%s) %s\n",
                       service_name, strerror(-status),
                       dcerpc_get_error(dce));
                exit(10);
        }

        do_request(dce);
}

/*
 * The password of user in realm from the file NTLM_USER_FILE names, which
 * libsmb2 uses too: domain:user:password lines. NULL if it is not there.
 */
static char *
find_password(const char *realm, const char *user)
{
        const char *name = getenv("NTLM_USER_FILE");
        char line[512];
        char *found = NULL;
        FILE *f;

        f = name ? fopen(name, "r") : NULL;
        if (f == NULL) {
                return NULL;
        }
        while (found == NULL && fgets(line, sizeof(line), f)) {
                char *u, *p;

                line[strcspn(line, "\r\n")] = '\0';
                u = strchr(line, ':');
                p = u ? strchr(u + 1, ':') : NULL;
                if (p == NULL) {
                        continue;
                }
                *u++ = '\0';
                *p++ = '\0';
                if (!strcasecmp(u, user) &&
                    (line[0] == '\0' || !strcasecmp(line, realm))) {
                        found = strdup(p);
                }
        }
        fclose(f);
        return found;
}

/* A tcp:// URL, taken apart in buf */
struct tcp_url {
        char *realm;
        char *user;
        char *host;
        uint16_t port;          /* 0: ask the endpoint mapper */
        char *service;
        int auth_level;         /* 0: none */
        char *target;
        int ndr;
        int timeout;
        char *buf;
};

static void
parse_tcp_url(struct tcp_url *url, const char *str)
{
        char *p, *arg;

        memset(url, 0, sizeof(*url));
        url->timeout = 30;
        url->buf = strdup(str);
        if (url->buf == NULL) {
                printf("Failed to allocate url\n");
                exit(10);
        }
        url->host = url->buf;
        arg = strchr(url->host, '?');
        if (arg) {
                *arg++ = '\0';
        }
        url->service = strchr(url->host, '/');
        if (url->service == NULL || url->service[1] == '\0') {
                printf("No service name in URL. Use tcp://<host>/<service>\n");
                exit(9);
        }
        *url->service++ = '\0';
        p = strrchr(url->host, '@');
        if (p) {
                *p = '\0';
                url->user = url->host;
                url->host = p + 1;
                p = strchr(url->user, ';');
                if (p) {
                        *p = '\0';
                        url->realm = url->user;
                        url->user = p + 1;
                }
        }
        /* [address]:port for IPv6 */
        p = url->host;
        if (*p == '[' && strchr(p, ']')) {
                url->host = p + 1;
                p = strchr(p, ']');
                *p++ = '\0';
        }
        p = strchr(p, ':');
        if (p) {
                char *end;
                long port = strtol(p + 1, &end, 10);

                if (end == p + 1 || *end != '\0' || port < 1 ||
                    port > 65535) {
                        printf("Bad port in URL: %s\n", p + 1);
                        exit(9);
                }
                *p = '\0';
                url->port = (uint16_t)port;
        }
        for (; arg; arg = p) {
                p = strchr(arg, '&');
                if (p) {
                        *p++ = '\0';
                }
                if (!strcmp(arg, "sign")) {
                        url->auth_level = DCERPC_AUTH_LEVEL_INTEGRITY;
                } else if (!strcmp(arg, "seal")) {
                        url->auth_level = DCERPC_AUTH_LEVEL_PRIVACY;
                } else if (!strcmp(arg, "ndr32")) {
                        url->ndr = 1;
                } else if (!strcmp(arg, "ndr64")) {
                        url->ndr = 2;
                } else if (!strncmp(arg, "target=", 7)) {
                        url->target = arg + 7;
                } else if (!strncmp(arg, "timeout=", 8)) {
                        url->timeout = atoi(arg + 8);
                } else {
                        printf("Unknown argument in URL: %s\n", arg);
                        exit(9);
                }
        }
        if ((url->user || url->target) && url->auth_level == 0) {
                printf("A user or target needs sign or seal in the URL, "
                       "for Kerberos\n");
                exit(9);
        }
}

/* A context for a tcp:// URL, not connected yet */
static struct dcerpc_context *
create_tcp_context(const struct tcp_url *url)
{
        struct dcerpc_context *dce;

        dce = dcerpc_create_context(NULL);
        if (dce == NULL) {
                printf("Failed to create dce context\n");
                exit(10);
        }
        dcerpc_set_ndr(dce, url->ndr);
        if (dcerpc_set_timeout(dce, url->timeout)) {
                printf("Bad timeout in URL\n");
                exit(9);
        }
        if (url->auth_level) {
                char *principal = NULL, *password = NULL;

                if (url->user) {
                        size_t len = strlen(url->user) + 2 +
                                (url->realm ? strlen(url->realm) : 0);

                        principal = malloc(len);
                        if (principal == NULL) {
                                printf("Failed to allocate principal\n");
                                exit(10);
                        }
                        snprintf(principal, len, "%s%s%s", url->user,
                                 url->realm ? "@" : "",
                                 url->realm ? url->realm : "");
                        password = find_password(url->realm ? url->realm : "",
                                                 url->user);
                }
                if (dcerpc_set_kerberos(dce, url->auth_level, principal,
                                        password, url->target)) {
                        printf("Failed to set up Kerberos. %s\n",
                               dcerpc_get_error(dce));
                        exit(10);
                }
                free(principal);
                free(password);
        }
        return dce;
}

int main(int argc, char *argv[])
{
        struct smb2_context *smb2 = NULL;
        struct dcerpc_context *dce;
        struct smb2_url *url = NULL;
        struct tcp_url tcp;
        int is_tcp;
	struct pollfd pfd;
        int fd, count, argi;
        uint8_t tmp[65536];
        ssize_t n;
        char *start, *p, *sep;
        const char *smb_url;
        const char *yaml_path;
        int rc = 0;

        /* Parse optional flags before positional arguments */
        argi = 1;
        while (argi < argc && argv[argi][0] == '-') {
                if (!strcmp(argv[argi], "-j") || !strcmp(argv[argi], "--json")) {
                        output_encoding = ENCODING_JSON;
                        argi++;
                } else if (!strcmp(argv[argi], "-x") || !strcmp(argv[argi], "--hex")) {
                        show_hex = 1;
                        argi++;
                } else if (!strcmp(argv[argi], "-c") || !strcmp(argv[argi], "--coder")) {
                        if (argi + 1 >= argc) {
                                fprintf(stderr, "%s requires a filename\n", argv[argi]);
                                usage(1);
                        }
                        if (load_coder(argv[argi + 1])) {
                                exit(9);
                        }
                        argi += 2;
                } else if (!strcmp(argv[argi], "-h") || !strcmp(argv[argi], "--help")) {
                        usage(0);
                } else {
                        fprintf(stderr, "Unknown option: %s\n", argv[argi]);
                        usage(1);
                }
        }

        if (argi >= argc) {
                usage(1);
        }
        smb_url = argv[argi++];
        yaml_path = (argi < argc) ? argv[argi] : NULL;

        memset(tmp, 0, sizeof(tmp));
        if (yaml_path == NULL) {
                n = read(0, tmp, sizeof(tmp) - 1);
        } else {
                fd = open(yaml_path, O_RDONLY);
                if (fd == -1) {
                        printf("Failed to open yaml file : %s\n", yaml_path);
                        exit(9);
                }
                n = read(fd, tmp, sizeof(tmp) - 1);
                close(fd);
        }
        if (n < 0) {
                printf("Failed to read yaml\n");
                exit(9);
        }
        tmp[n] = '\0';

        /*
         * Split the yaml into one buffer per request.
         * Requests are separated by a line consisting of just "---".
         */
        count = 0;
        start = (char *)tmp;
        p = start;
        while (1) {
                size_t len;

                sep = NULL;
                for (; *p; p++) {
                        if ((p == (char *)tmp || p[-1] == '\n') &&
                            p[0] == '-' && p[1] == '-' && p[2] == '-' &&
                            (p[3] == '\n' || p[3] == '\0' ||
                             (p[3] == '\r' && (p[4] == '\n' || p[4] == '\0')))) {
                                sep = p;
                                break;
                        }
                }

                len = (sep ? sep : (char *)tmp + n) - start;
                while (len > 0 && (start[len - 1] == '\n' ||
                                   start[len - 1] == '\r')) {
                        len--;
                }
                while (len > 0 && (*start == '\n' || *start == '\r')) {
                        start++;
                        len--;
                }

                if (len > 0) {
                        if (count >= MAXOPDATA) {
                                printf("Too many yaml requests (max %d)\n",
                                       MAXOPDATA);
                                exit(9);
                        }
                        if (len >= sizeof(opdata[count].buf)) {
                                printf("Yaml request too large\n");
                                exit(9);
                        }
                        memcpy(opdata[count].buf, start, len);
                        opdata[count].buf[len] = '\0';
                        count++;
                }

                if (!sep) {
                        break;
                }

                /* Skip past the "---" line */
                p = sep + 3;
                if (*p == '\r') {
                        p++;
                }
                if (*p == '\n') {
                        p++;
                }
                start = p;
        }

        if (count == 0) {
                printf("No yaml requests found\n");
                exit(9);
        }
        num_ops = count;

        is_tcp = !strncmp(smb_url, "tcp://", 6);
        if (is_tcp) {
                parse_tcp_url(&tcp, smb_url + 6);
                service_name = tcp.service;
                dce = create_tcp_context(&tcp);
        } else {
                smb2 = smb2_init_context();
                if (smb2 == NULL) {
                        fprintf(stderr, "Failed to init context\n");
                        exit(10);
                }

                url = smb2_parse_url(smb2, smb_url);
                if (url == NULL) {
                        fprintf(stderr, "Failed to parse url: %s\n",
                                smb2_get_error(smb2));
                        exit(9);
                }
                if (url->path == NULL || url->path[0] == '\0') {
                        printf("No service name in URL. Use smb://<host>/IPC$/<service>\n");
                        exit(9);
                }

                if (url->user) {
                        smb2_set_user(smb2, url->user);
                }
                if (url->domain) {
                        smb2_set_domain(smb2, url->domain);
                }

                smb2_set_security_mode(smb2, SMB2_NEGOTIATE_SIGNING_ENABLED);

                if (smb2_connect_share(smb2, url->server, url->share, NULL) < 0) {
                        printf("Failed to connect to IPC$. %s\n",
                               smb2_get_error(smb2));
                        exit(10);
                }

                dce = dcerpc_create_context(smb2);
                if (dce == NULL) {
                        const char *err = smb2_get_error(smb2);

                        printf("Failed to create dce context. %s\n",
                               err[0] ? err :
                               "libdcerpc was built without libsmb2");
                        exit(10);
                }
                service_name = url->path;
        }
        if (show_hex) {
                dcerpc_set_stub_cb(dce, stub_cb, NULL);
        }

        service = find_service(service_name);
        if (service == NULL) {
                service = load_installed_coder(service_name);
        }
        if (service == NULL) {
                service = find_service_alias(service_name);
        }
        if (service == NULL) {
                printf("Could not find a service with the name %s\n", service_name);
                exit(9);
        }
        
        if (is_tcp ?
            dcerpc_connect_tcp_async(dce, tcp.host, tcp.port,
                                     service->interface, co_cb, NULL) :
            dcerpc_connect_context_async(dce,
                       service->pipe ? service->pipe : service_name,
                       service->interface,
                       co_cb, NULL)) {
                printf("Failed to connect dce context. %s\n",
                       dcerpc_get_error(dce));
                exit(10);
        }

        while (!is_finished) {
                pfd.fd = dcerpc_get_fd(dce);
                pfd.events = dcerpc_which_events(dce);

                if (poll(&pfd, 1, 1000) < 0) {
                        printf("Poll failed");
                        exit(10);
                }
                /* also when nothing happened: it checks the timeouts */
                if (dcerpc_service(dce, pfd.revents) < 0) {
                        printf("Connection failed with : %s\n",
                               dcerpc_get_error(dce));
                        rc = 10;
                        break;
                }
        }

        dcerpc_destroy_context(dce);
        if (is_tcp) {
                free(tcp.buf);
        } else {
                smb2_disconnect_share(smb2);
                smb2_destroy_url(url);
                smb2_destroy_context(smb2);
        }
        
	return rc;
}
