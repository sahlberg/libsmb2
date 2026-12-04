/* -*-  mode:c; tab-width:8; c-basic-offset:8; indent-tabs-mode:nil;  -*- */
/*
   Copyright (C) 2016 by Ronnie Sahlberg <ronniesahlberg@gmail.com>

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#if !defined(__amigaos4__) && !defined(__AMIGA__) && !defined(__AROS__)
#include <poll.h>
#endif
#include <getopt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "smb2.h"
#include "libsmb2.h"
#include "libsmb2-raw.h"

#if defined(__amigaos4__) || defined(__AMIGA__) || defined(__AROS__)
struct pollfd {
        int fd;
        short events;
        short revents;
};

int poll(struct pollfd *fds, unsigned int nfds, int timo);
#endif

int usage(void)
{
        fprintf(stderr, "Usage:\n"
                "smb2-put-async [--chunksize <bytes>] [--concurrency <n>] "
                "<file> <smb2-url>\n\n"
                "--chunksize, -c    bytes per write (default 1024)\n"
                "--concurrency, -n  writes kept in flight at a time "
                "(default 1)\n\n"
                "URL format: "
                "smb://[<domain;][<username>@]<host>>[:<port>]/<share>/<path>\n");
        exit(1);
}

struct put_state {
        int fd;
        struct smb2fh *fh;
        uint64_t size;          /* of the local file */
        uint64_t next;          /* where the next write starts */
        int inflight;
        int concurrency;
        size_t chunksize;
        struct write_slot *free_slots;
};

/* one write in flight: its buffer, where it goes, how much of it is done */
struct write_slot {
        struct put_state *ps;
        struct write_slot *next_free;
        uint8_t *buf;
        uint64_t offset;
        uint32_t len;
        uint32_t done;
};

void write_cb(struct smb2_context *smb2, int status,
                void *command_data, void *private_data);

static void send_write(struct smb2_context *smb2, struct write_slot *slot)
{
        if (smb2_pwrite_async(smb2, slot->ps->fh, slot->buf + slot->done,
                              slot->len - slot->done,
                              slot->offset + slot->done, write_cb, slot) < 0) {
                printf("smb2_pwrite_async failed. %s\n", smb2_get_error(smb2));
                exit(10);
        }
}

/* writes started until concurrency of them are in flight, or the file is all sent */
static void fill_pipeline(struct smb2_context *smb2, struct put_state *ps)
{
        while (ps->inflight < ps->concurrency && ps->next < ps->size &&
               ps->free_slots != NULL) {
                struct write_slot *slot = ps->free_slots;
                size_t len = ps->chunksize;
                ssize_t count;

                if (len > ps->size - ps->next) {
                        len = (size_t)(ps->size - ps->next);
                }
                if (lseek(ps->fd, (off_t)ps->next, SEEK_SET) == (off_t)-1 ||
                    (count = read(ps->fd, slot->buf, len)) != (ssize_t)len) {
                        printf("Failed to read the local file at %llu\n",
                               (unsigned long long)ps->next);
                        exit(10);
                }
                ps->free_slots = slot->next_free;
                slot->offset = ps->next;
                slot->len = (uint32_t)len;
                slot->done = 0;
                ps->next += len;
                ps->inflight++;
                send_write(smb2, slot);
        }
}

void write_cb(struct smb2_context *smb2, int status,
                void *command_data, void *private_data)
{
        struct write_slot *slot = private_data;
        struct put_state *ps = slot->ps;

        (void)command_data;
        if (status < 0) {
                printf("failed to write to share (%s) %s\n",
                       strerror(-status), smb2_get_error(smb2));
                exit(10);
        }
        if (status == 0) {
                printf("the server wrote nothing at %llu\n",
                       (unsigned long long)(slot->offset + slot->done));
                exit(10);
        }
        slot->done += status;
        if (slot->done < slot->len) {
                /* a short write: the rest of it again */
                send_write(smb2, slot);
                return;
        }
        slot->next_free = ps->free_slots;
        ps->free_slots = slot;
        ps->inflight--;
        fill_pipeline(smb2, ps);
}

int main(int argc, char *argv[])
{
        struct smb2_context *smb2;
        struct smb2_url *url;
        struct put_state ps;
        struct write_slot *slots;
        struct pollfd pfd;
        struct stat st;
        static const struct option long_opts[] = {
                { "chunksize", required_argument, NULL, 'c' },
                { "concurrency", required_argument, NULL, 'n' },
                { NULL, 0, NULL, 0 }
        };
        int c, i;

        memset(&ps, 0, sizeof(ps));
        ps.chunksize = 1024;
        ps.concurrency = 1;
        while ((c = getopt_long(argc, argv, "c:n:", long_opts, NULL)) != -1) {
                switch (c) {
                case 'c':
                        ps.chunksize = strtoul(optarg, NULL, 0);
                        if (ps.chunksize == 0) {
                                usage();
                        }
                        break;
                case 'n':
                        ps.concurrency = atoi(optarg);
                        if (ps.concurrency <= 0) {
                                usage();
                        }
                        break;
                default:
                        usage();
                }
        }
        if (argc - optind < 2) {
                usage();
        }
        argv += optind - 1;

        ps.fd = open(argv[1], O_RDONLY);
        if (ps.fd == -1 || fstat(ps.fd, &st) == -1) {
                printf("Failed to open local file %s (%s)\n", argv[1],
                       strerror(errno));
                exit(10);
        }
        ps.size = (uint64_t)st.st_size;

        slots = calloc(ps.concurrency, sizeof(*slots));
        if (slots == NULL) {
                fprintf(stderr, "Failed to allocate the write slots\n");
                exit(10);
        }
        for (i = 0; i < ps.concurrency; i++) {
                slots[i].ps = &ps;
                slots[i].buf = malloc(ps.chunksize);
                if (slots[i].buf == NULL) {
                        fprintf(stderr, "Failed to allocate %zu bytes\n",
                                ps.chunksize);
                        exit(10);
                }
                slots[i].next_free = ps.free_slots;
                ps.free_slots = &slots[i];
        }

	smb2 = smb2_init_context();
        if (smb2 == NULL) {
                fprintf(stderr, "Failed to init context\n");
                exit(0);
        }

        url = smb2_parse_url(smb2, argv[2]);
        if (url == NULL) {
                fprintf(stderr, "Failed to parse url: %s\n",
                        smb2_get_error(smb2));
                exit(0);
        }

        if (url->domain) {
                smb2_set_domain(smb2, url->domain);
        }

        smb2_set_security_mode(smb2, SMB2_NEGOTIATE_SIGNING_ENABLED);
	if (smb2_connect_share(smb2, url->server, url->share, url->user) != 0) {
		printf("smb2_connect_share failed. %s\n", smb2_get_error(smb2));
		exit(10);
	}

        ps.fh = smb2_open(smb2, url->path, O_WRONLY|O_CREAT|O_TRUNC);
        if (ps.fh == NULL) {
		printf("smb2_open failed. %s\n", smb2_get_error(smb2));
		exit(10);
        }

        fill_pipeline(smb2, &ps);
        while (ps.inflight > 0 || ps.next < ps.size) {
		pfd.fd = smb2_get_fd(smb2);
		pfd.events = smb2_which_events(smb2);

		if (poll(&pfd, 1, 1000) < 0) {
			printf("Poll failed");
			exit(10);
		}
                if (pfd.revents == 0) {
                        continue;
                }
		if (smb2_service(smb2, pfd.revents) < 0) {
			printf("smb2_service failed with : %s\n",
                               smb2_get_error(smb2));
			exit(10);
		}
	}

        close(ps.fd);
        smb2_close(smb2, ps.fh);
        smb2_disconnect_share(smb2);
        smb2_destroy_url(url);
        smb2_destroy_context(smb2);
        for (i = 0; i < ps.concurrency; i++) {
                free(slots[i].buf);
        }
        free(slots);

	return 0;
}
