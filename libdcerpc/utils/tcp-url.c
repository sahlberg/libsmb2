/* -*-  mode:c; tab-width:8; c-basic-offset:8; indent-tabs-mode:nil;  -*- */
/*
   Copyright (C) 2026 by Ronnie Sahlberg <ronniesahlberg@gmail.com>

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include <dcerpc/dcerpc.h>

#include "tcp-url.h"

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

void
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
        if (url->service) {
                *url->service++ = '\0';
                if (url->service[0] == '\0') {
                        url->service = NULL;
                }
        }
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

struct dcerpc_context *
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
