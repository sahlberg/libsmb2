/* -*-  mode:c; tab-width:8; c-basic-offset:8; indent-tabs-mode:nil;  -*- */
/*
   Copyright (C) 2016 by Ronnie Sahlberg <ronniesahlberg@gmail.com>

   Portions of this code are copyright 2017 to Primary Data Inc.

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

#ifdef HAVE_SYS_TYPES_H
#include <sys/types.h>
#endif

#ifdef HAVE_SYS_STAT_H
#include <sys/stat.h>
#endif

#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif

#ifdef HAVE_SYS_UNISTD_H
#include <sys/unistd.h>
#endif

#include <errno.h>
#include <stdio.h>

#ifdef HAVE_SYS_POLL_H
#include <sys/poll.h>
#endif

#ifdef HAVE_POLL_H
#include <poll.h>
#endif

#ifdef HAVE_TIME_H
#include <time.h>
#endif

#ifdef HAVE_SYS_TIME_H
#include <sys/time.h>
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

#if (defined(_WIN32) && !defined(__MINGW32__)) || defined(_XBOX) || defined(__AROS__)
#include "asprintf.h"
#endif

#include "compat.h"

#include "sha.h"
#include "sha-private.h"

#include "slist.h"
#include "smb2.h"
#include "libsmb2.h"
#include "libsmb2-raw.h"
#include "libsmb2-private.h"
#include "smb2-signing.h"
#include "portable-endian.h"
#include "ntlmssp.h"

#ifdef HAVE_LIBKRB5
#include "krb5-wrapper.h"
#endif
#include "spnego-wrapper.h"

#if defined(ESP_PLATFORM)
#define DEFAULT_OUTPUT_BUFFER_LENGTH 512
#elif defined(__PS2__)
#define DEFAULT_OUTPUT_BUFFER_LENGTH 4096
#else
#define DEFAULT_OUTPUT_BUFFER_LENGTH 0xffff
#endif

/* The output buffer of a QUERY_DIRECTORY: as large as a reply we accept
 * (MaxReadSize, at most 8 MiB) and the credits we hold allow. */
static uint32_t
smb2_query_directory_length(struct smb2_context *smb2)
{
        uint32_t len = DEFAULT_OUTPUT_BUFFER_LENGTH;

#if !defined(ESP_PLATFORM) && !defined(__PS2__)
        if (smb2->supports_multi_credit &&
            smb2->max_transact_size > len && smb2->max_read_size > len) {
                len = smb2->max_transact_size < smb2->max_read_size ?
                        smb2->max_transact_size : smb2->max_read_size;
                if (len > (uint32_t)smb2->credits * 65536) {
                        len = (uint32_t)smb2->credits * 65536;
                }
                if (len < DEFAULT_OUTPUT_BUFFER_LENGTH) {
                        len = DEFAULT_OUTPUT_BUFFER_LENGTH;
                }
        }
#endif
        return len;
}

/* strings used to derive SMB signing and encryption keys */
static const char SMBSigningKey[] = "SMBSigningKey";
static const char SMBC2SCipherKey[] = "SMBC2SCipherKey";
static const char SMBS2CCipherKey[] = "SMBS2CCipherKey";
static const char SMB2AESCMAC[] = "SMB2AESCMAC";
static const char SmbSign[] = "SmbSign";
static const char SMB2AESCCM[] = "SMB2AESCCM";
static const char ServerOut[] = "ServerOut";
static const char ServerIn[] = "ServerIn ";
/* and the application key */
static const char SMB2APP[] = "SMB2APP";
static const char SmbRpc[] = "SmbRpc";
static const char SMBAppKey[] = "SMBAppKey";

const smb2_file_id compound_file_id = {
        0xff, 0xff, 0xff, 0xff,  0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff,  0xff, 0xff, 0xff, 0xff
};

/* NTLMSSP takes 2 or 3, Kerberos 1 or 2 */
#define SMB2_MAX_SESSION_SETUP_LEGS 16

struct connect_data {
        smb2_command_cb cb;
        void *cb_data;

        const char *server;
        const char *share;
        const char *user;

        /* UNC for the share in utf8 as well as utf16 formats */
        char *utf8_unc;
        struct smb2_utf16 *utf16_unc;

        void *auth_data;

        /* if context is being served by our server */
        struct smb2_server *server_context;

        /* Server: the initiator's SPNEGO MechTypeList, and the
         * negTokenResp choosing NTLMSSP over its preferred mech. */
        uint8_t *mech_types;
        int mech_types_len;
        int ntlm_counter_proposed;
        void *select_ntlmssp;
        /* SESSION_SETUP legs in the session setup going on */
        int session_setup_legs;
};

struct smb2fh {
        smb2_command_cb cb;
        void *cb_data;

        int has_open_tree_id;
        uint32_t open_tree_id;
        smb2_file_id file_id;
        int64_t offset;
        int64_t end_of_file;

        /*
         * Kept so that we can open the target instead if the server tells
         * us that the path we asked for was a symlink. Only set for the
         * plain open path, we do not chase links for an open that asked
         * for a lease or that hands the pdu back to the caller.
         */
        char *path;
        int flags;
        int symlink_hops;

        /*
         * For smb2_open_async_pdu(): the pdu the caller owns, until the
         * first callback runs. Freeing the pdu before that cancels the
         * open, which then frees fh and calls cancel_free_cb(cb_data).
         */
        struct smb2_pdu *cancel_pdu;
        void (*cancel_free_cb)(void *);

        /* Tracked on the context so smb2_destroy_context() can free
         * unclosed handles; doubly linked so cancellation can unlink
         * without a context. */
        struct smb2fh *next, **prev;
};

/* A raw FileId may have been wrapped before a tree was connected. */
static uint32_t
file_handle_tree_id(struct smb2_context *smb2, const struct smb2fh *fh)
{
        return fh->has_open_tree_id ? fh->open_tree_id : smb2_tree_id(smb2);
}

void
smb2_close_context(struct smb2_context *smb2)
{
        if (smb2 == NULL) {
                return;
        }

        if (SMB2_VALID_SOCKET(smb2->fd)) {
                if (smb2->change_fd) {
                        smb2->change_fd(smb2, smb2->fd, SMB2_DEL_FD);
                }
                close(smb2->fd);
                smb2->fd = SMB2_INVALID_SOCKET;
        }
        smb2_quic_reset(smb2);
        smb2_rdma_reset(smb2);
        smb2_drop_late_creates(smb2);

        smb2->message_id = 0;
        smb2->credits = 0;
        smb2->session_id = 0;
        smb2->enc_keys_ready = 0;
        smb2->send_broken = 0;
        smb2->tree_id_top = 0;
        smb2->tree_id_cur = 0;
        smb2->tree_id[0] = 0xdeadbeef;
        memset(smb2->signing_key, 0, SMB2_KEY_SIZE);
        memset(smb2->application_key, 0, SMB2_KEY_SIZE);
        if (smb2->session_key) {
                free(smb2->session_key);
                smb2->session_key = NULL;
        }
        smb2->session_key_size = 0;
}

static int
send_session_setup_request(struct smb2_context *smb2,
                           struct connect_data *c_data,
                           unsigned char *buf, int len);

/* Track an open handle on its context for the destroy sweep. */
static void
smb2_track_fh(struct smb2_context *smb2, struct smb2fh *fh)
{
        fh->prev = &smb2->fhs;
        fh->next = smb2->fhs;
        if (fh->next) {
                fh->next->prev = &fh->next;
        }
        smb2->fhs = fh;
}

static void
smb2_track_dir(struct smb2_context *smb2, struct smb2dir *dir)
{
        dir->prev = &smb2->dirs;
        dir->next = smb2->dirs;
        if (dir->next) {
                dir->next->prev = &dir->next;
        }
        smb2->dirs = dir;
}

void
free_smb2dir(struct smb2_context *smb2, struct smb2dir *dir)
{
        if (dir->prev) {
                *dir->prev = dir->next;
        }
        if (dir->next) {
                dir->next->prev = dir->prev;
        }
        while (dir->entries) {
                struct smb2_dirent_internal *e = dir->entries->next;

                free(discard_const(dir->entries->dirent.name));
                free(dir->entries);
                dir->entries = e;
        }
        if (dir->free_cb_data) {
                dir->free_cb_data(dir->cb_data);
        }
        free(dir);
}

void
smb2_seekdir(struct smb2_context *smb2, struct smb2dir *dir,
                  long loc)
{
        if (dir == NULL){
                return;
        }
        dir->current_entry = dir->entries;
        dir->index = 0;

        while (dir->current_entry && loc--) {
                dir->current_entry = dir->current_entry->next;
                dir->index++;
        }
}

long
smb2_telldir(struct smb2_context *smb2, struct smb2dir *dir)
{
        if (dir == NULL) {
                return -EINVAL;
        }
        return dir->index;
}

void
smb2_rewinddir(struct smb2_context *smb2,
                    struct smb2dir *dir)
{
        if (dir == NULL) {
                return;
        }
        dir->current_entry = dir->entries;
        dir->index = 0;
}

struct smb2dirent *
smb2_readdir(struct smb2_context *smb2,
             struct smb2dir *dir)
{
        struct smb2dirent *ent;
        if ((dir == NULL) || (dir->current_entry == NULL)) {
                return NULL;
        }

        ent = &dir->current_entry->dirent;
        dir->current_entry = dir->current_entry->next;
        dir->index++;

        return ent;
}

void
smb2_closedir(struct smb2_context *smb2, struct smb2dir *dir)
{
        if ((smb2 == NULL) || (dir == NULL)) {
                return;
        }
        free_smb2dir(smb2, dir);
}

/*
 * Map the windows file attributes, and for a reparse point also the
 * reparse tag, onto a posix-like file type.
 *
 * Only a few reparse tags redirect to a different name and thus behave
 * like a posix symlink. Most of the tags are just private data for a
 * filter driver, for example deduplication, compression, hsm or cloud
 * storage such as onedrive, and for those the file is still an ordinary
 * file that we can read and write as usual. Reporting all of them as
 * links, which is what we used to do, breaks any application that
 * handles links the posix way.
 *
 * For a tag we do not know about we fall back to the name surrogate bit,
 * which is how microsoft tells us whether the object names some other
 * entity or not. [MS-FSCC] 2.1.2.1
 */
static void
smb2_set_stat_type(struct smb2_stat_64 *st, uint32_t attributes,
                   uint32_t reparse_tag)
{
        st->smb2_attributes = attributes;
        st->smb2_reparse_tag = 0;

        if (attributes & SMB2_FILE_ATTRIBUTE_DIRECTORY) {
                st->smb2_type = SMB2_TYPE_DIRECTORY;
        } else {
                st->smb2_type = SMB2_TYPE_FILE;
        }

        if (!(attributes & SMB2_FILE_ATTRIBUTE_REPARSE_POINT)) {
                return;
        }
        st->smb2_reparse_tag = reparse_tag;

        switch (reparse_tag) {
        case 0:
                /*
                 * The server did not tell us the tag. Assume it is a link,
                 * which is the safer guess for a reparse point and also
                 * what libsmb2 has always reported.
                 */
                st->smb2_type = SMB2_TYPE_LINK;
                break;
        case SMB2_REPARSE_TAG_SYMLINK:
        case SMB2_REPARSE_TAG_MOUNT_POINT:
        case SMB2_REPARSE_TAG_LX_SYMLINK:
                st->smb2_type = SMB2_TYPE_LINK;
                break;
        case SMB2_REPARSE_TAG_LX_FIFO:
                st->smb2_type = SMB2_TYPE_FIFO;
                break;
        case SMB2_REPARSE_TAG_LX_CHR:
                st->smb2_type = SMB2_TYPE_CHARDEV;
                break;
        case SMB2_REPARSE_TAG_LX_BLK:
                st->smb2_type = SMB2_TYPE_BLOCKDEV;
                break;
        case SMB2_REPARSE_TAG_AF_UNIX:
                st->smb2_type = SMB2_TYPE_SOCKET;
                break;
        default:
                if (SMB2_REPARSE_TAG_IS_NAME_SURROGATE(reparse_tag)) {
                        st->smb2_type = SMB2_TYPE_LINK;
                }
                break;
        }
}

static int
decode_dirents(struct smb2_context *smb2, struct smb2dir *dir,
               struct smb2_iovec *vec)
{
        struct smb2_dirent_internal *ent;
        struct smb2_fileidfulldirectoryinformation fs;
        uint32_t offset = 0;

        do {
                struct smb2_iovec tmp_vec _U_;

                /* Make sure we do not go beyond end of vector */
                if (offset >= vec->len) {
                        smb2_set_error(smb2, "Malformed query reply.");
                        return -EIO;
                }

                ent = calloc(1, sizeof(struct smb2_dirent_internal));
                if (ent == NULL) {
                        smb2_set_error(smb2, "Failed to allocate "
                                       "dirent_internal");
                        return -ENOMEM;
                }
                SMB2_LIST_ADD(&dir->entries, ent);


                tmp_vec.buf = &vec->buf[offset];
                tmp_vec.len = vec->len - offset;

                memset(&fs, 0, sizeof(fs));
                if (smb2_decode_fileidfulldirectoryinformation(smb2, &fs,
                                                               &tmp_vec)) {
                        /* fs holds nothing from this entry (or stale data
                         * from the previous one): do not let two entries
                         * own the same name, and stop the walk here. */
                        return -EIO;
                }
                /* steal the name */
                ent->dirent.name = fs.name;
                /*
                 * For a reparse point the server overloads the ea_size
                 * field with the reparse tag, so we get the tag for free
                 * here without having to open every single entry.
                 */
                smb2_set_stat_type(&ent->dirent.st, fs.file_attributes,
                                   (fs.file_attributes &
                                    SMB2_FILE_ATTRIBUTE_REPARSE_POINT) ?
                                   fs.ea_size : 0);
                ent->dirent.st.smb2_nlink = 0;
                ent->dirent.st.smb2_ino = fs.file_id;
                ent->dirent.st.smb2_size = fs.end_of_file;
                ent->dirent.st.smb2_atime = fs.last_access_time.tv_sec;
                ent->dirent.st.smb2_atime_nsec = fs.last_access_time.tv_usec * 1000;
                ent->dirent.st.smb2_mtime = fs.last_write_time.tv_sec;
                ent->dirent.st.smb2_mtime_nsec = fs.last_write_time.tv_usec * 1000;
                ent->dirent.st.smb2_ctime = fs.change_time.tv_sec;
                ent->dirent.st.smb2_ctime_nsec = fs.change_time.tv_usec * 1000;
                ent->dirent.st.smb2_btime = fs.creation_time.tv_sec;
                ent->dirent.st.smb2_btime_nsec = fs.creation_time.tv_usec * 1000;

                /* NextEntryOffset is a uint32 from the wire: it must move
                 * forward and stay inside the buffer, or the walk can wrap
                 * back and allocate entries forever. A non-final entry is
                 * at least the 80-byte fixed part of
                 * FILE_ID_FULL_DIRECTORY_INFORMATION, so smaller steps only
                 * overlap entries and amplify one heap allocation per few
                 * wire bytes. */
                if ((fs.next_entry_offset != 0 && fs.next_entry_offset < 80)
                    || fs.next_entry_offset > vec->len - offset) {
                        smb2_set_error(smb2, "Malformed query reply.");
                        return -EIO;
                }
                offset += fs.next_entry_offset;
        } while (fs.next_entry_offset);

        return 0;
}

/*
 * A reply that is an error to us can still carry an output buffer to free:
 * one with a warning status, or after a create that failed. It has none when
 * command_data is a struct smb2_error_reply, see smb2_is_error_response().
 */
int
smb2_reply_has_output(uint32_t status, const void *command_data)
{
        if (command_data == NULL || status == SMB2_STATUS_STOPPED_ON_SYMLINK) {
                return 0;
        }
        return status == SMB2_STATUS_MORE_PROCESSING_REQUIRED ||
                (status & SMB2_STATUS_SEVERITY_MASK) !=
                SMB2_STATUS_SEVERITY_ERROR;
}

static void
close_file_id_cb(struct smb2_context *smb2 _U_, int status _U_,
                 void *command_data _U_, void *private_data _U_)
{
}

/* Close a handle that the caller never got. Nobody waits for the reply. */
void
smb2_close_file_id(struct smb2_context *smb2, const smb2_file_id file_id,
                   uint32_t tree_id)
{
        struct smb2_close_request req;
        struct smb2_pdu *pdu;

        /* The server closes it with the connection */
        if (!SMB2_VALID_SOCKET(smb2->fd)) {
                return;
        }
        memset(&req, 0, sizeof(struct smb2_close_request));
        memcpy(req.file_id, file_id, SMB2_FD_SIZE);
        pdu = smb2_cmd_close_async(smb2, &req, close_file_id_cb, NULL);
        if (pdu) {
                smb2_set_tree_id_for_pdu(smb2, pdu, tree_id);
                smb2_queue_pdu(smb2, pdu);
        }
}

/* The opendir failed with the directory open */
static void
opendir_failed(struct smb2_context *smb2, struct smb2dir *dir, int status)
{
        uint32_t tree_id = smb2_tree_id(smb2);

        dir->cb(smb2, status, NULL, dir->cb_data);
        smb2_close_file_id(smb2, dir->file_id, tree_id);
        free_smb2dir(smb2, dir);
}

static void
od_close_cb(struct smb2_context *smb2, int status,
         void *command_data, void *private_data)
{
        struct smb2dir *dir = private_data;

        if (status != SMB2_STATUS_SUCCESS) {
                smb2_set_nterror(smb2, status, "Close failed with (0x%08x) %s",
                                 status, nterror_to_str(status));
                dir->cb(smb2, -nterror_to_errno(status),
                        NULL, dir->cb_data);
                free_smb2dir(smb2, dir);
                return;
        }

        dir->current_entry = dir->entries;
        dir->index = 0;

        /* dir will be freed in smb2_closedir() */
        dir->cb(smb2, 0, dir, dir->cb_data);
}

static void
query_cb(struct smb2_context *smb2, int status,
         void *command_data, void *private_data)
{
        struct smb2dir *dir = private_data;
        struct smb2_query_directory_reply *rep = command_data;

        if (status == SMB2_STATUS_SUCCESS) {
                struct smb2_iovec vec _U_;
                struct smb2_query_directory_request req;
                struct smb2_pdu *pdu;
                int ret;

                vec.buf = rep->output_buffer;
                vec.len = rep->output_buffer_length;

                ret = decode_dirents(smb2, dir, &vec);
                if (ret < 0) {
                        opendir_failed(smb2, dir, ret);
                        return;
                }

                /* We need to get more data */
                memset(&req, 0, sizeof(struct smb2_query_directory_request));
                req.file_information_class = SMB2_FILE_ID_FULL_DIRECTORY_INFORMATION;
                req.flags = 0;
                memcpy(req.file_id, dir->file_id, SMB2_FD_SIZE);
                req.output_buffer_length = smb2_query_directory_length(smb2);
                req.name = "*";

                pdu = smb2_cmd_query_directory_async(smb2, &req, query_cb, dir);
                if (pdu == NULL) {
                        opendir_failed(smb2, dir, -ENOMEM);
                        return;
                }
                smb2_queue_pdu(smb2, pdu);
                if (smb2->queue_rejected) {
                        dir->cb(smb2, -EIO, NULL, dir->cb_data);
                        free_smb2dir(smb2, dir);
                        return;
                }

                return;
        }

        if (status == SMB2_STATUS_NO_MORE_FILES) {
                struct smb2_close_request req;
                struct smb2_pdu *pdu;

                /* We have all the data */
                memset(&req, 0, sizeof(struct smb2_close_request));
                req.flags = SMB2_CLOSE_FLAG_POSTQUERY_ATTRIB;
                memcpy(req.file_id, dir->file_id, SMB2_FD_SIZE);

                pdu = smb2_cmd_close_async(smb2, &req, od_close_cb, dir);
                if (pdu == NULL) {
                        dir->cb(smb2, -ENOMEM, NULL, dir->cb_data);
                        free_smb2dir(smb2, dir);
                        return;
                }
                smb2_queue_pdu(smb2, pdu);
                if (smb2->queue_rejected) {
                        dir->cb(smb2, -EIO, NULL, dir->cb_data);
                        free_smb2dir(smb2, dir);
                        return;
                }

                return;
        }

        smb2_set_nterror(smb2, status, "Query directory failed with (0x%08x) %s. %s",
                       status, nterror_to_str(status),
                       smb2_get_error(smb2));
        opendir_failed(smb2, dir, -nterror_to_errno(status));
}

/* The caller freed the opendir pdu before its callback ran */
static void
opendir_cancelled(void *private_data)
{
        struct smb2dir *dir = private_data;

        if (dir->cancel_free_cb) {
                dir->cancel_free_cb(dir->cb_data);
        }
        free_smb2dir(NULL, dir);
}

static void
opendir_cb(struct smb2_context *smb2, int status,
           void *command_data, void *private_data)
{
        struct smb2dir *dir = private_data;
        struct smb2_create_reply *rep = command_data;
        struct smb2_query_directory_request req;
        struct smb2_pdu *pdu;

        /* Completed: freeing the caller's pdu no longer cancels */
        if (dir->cancel_pdu) {
                dir->cancel_pdu->free_cb = NULL;
                dir->cancel_pdu = NULL;
        }

        if (status != SMB2_STATUS_SUCCESS) {
                smb2_set_nterror(smb2, status, "Opendir failed with (0x%08x) %s.",
                               status, nterror_to_str(status));
                dir->cb(smb2, -nterror_to_errno(status), NULL, dir->cb_data);
                free_smb2dir(smb2, dir);
                return;
        }

        memcpy(dir->file_id, rep->file_id, SMB2_FD_SIZE);

        memset(&req, 0, sizeof(struct smb2_query_directory_request));
        req.file_information_class = SMB2_FILE_ID_FULL_DIRECTORY_INFORMATION;
        req.flags = 0;
        memcpy(req.file_id, dir->file_id, SMB2_FD_SIZE);
        req.output_buffer_length = smb2_query_directory_length(smb2);
        req.name = "*";

        pdu = smb2_cmd_query_directory_async(smb2, &req, query_cb, dir);
        if (pdu == NULL) {
                smb2_set_error(smb2, "Failed to create query command.");
                opendir_failed(smb2, dir, -ENOMEM);
                return;
        }
        smb2_queue_pdu(smb2, pdu);
        if (smb2->queue_rejected) {
                dir->cb(smb2, -EIO, NULL, dir->cb_data);
                free_smb2dir(smb2, dir);
        }
}

static struct smb2_pdu *
_smb2_opendir_async(struct smb2_context *smb2, const char *path,
                    smb2_command_cb cb, void *cb_data, void (*free_cb)(void *),
                    int caller_frees_pdu)
{
        struct smb2_create_request req;
        struct smb2dir *dir;
        struct smb2_pdu *pdu;

        if (smb2 == NULL) {
                return NULL;
        }

        if (path == NULL) {
                path = "";
        }

        dir = calloc(1, sizeof(struct smb2dir));
        if (dir == NULL) {
                smb2_set_error(smb2, "Failed to allocate smb2dir.");
                return NULL;
        }
        dir->cb = cb;
        dir->cb_data = cb_data;
        smb2_track_dir(smb2, dir);

        memset(&req, 0, sizeof(struct smb2_create_request));
        req.requested_oplock_level = SMB2_OPLOCK_LEVEL_NONE;
        req.impersonation_level = SMB2_IMPERSONATION_IMPERSONATION;
        req.desired_access = SMB2_FILE_LIST_DIRECTORY | SMB2_FILE_READ_ATTRIBUTES;
        req.file_attributes = SMB2_FILE_ATTRIBUTE_DIRECTORY;
        req.share_access = SMB2_FILE_SHARE_READ | SMB2_FILE_SHARE_WRITE |
                SMB2_FILE_SHARE_DELETE;
        req.create_disposition = SMB2_FILE_OPEN;
        req.create_options = SMB2_FILE_DIRECTORY_FILE;
        req.name = path;

        pdu = smb2_cmd_create_async(smb2, &req, opendir_cb, dir);
        if (pdu == NULL) {
                free_smb2dir(smb2, dir);
                smb2_set_error(smb2, "Failed to create opendir command.");
                return NULL;
        }
        if (caller_frees_pdu) {
                dir->cancel_pdu = pdu;
                dir->cancel_free_cb = free_cb;
                pdu->free_cb = opendir_cancelled;
        }
        pdu->close_if_late = 1;
        pdu->caller_frees_pdu = caller_frees_pdu;
        smb2_queue_pdu(smb2, pdu);
        if (smb2->queue_rejected) {
                /* Same as a failed create: the callback does not run, and
                 * free_cb is only for an explicit cancel of a returned pdu. */
                if (caller_frees_pdu) {
                        pdu->free_cb = NULL;
                        smb2_free_pdu(smb2, pdu);
                }
                free_smb2dir(smb2, dir);
                return NULL;
        }

        return pdu;
}

struct smb2_pdu *
smb2_opendir_async_pdu(struct smb2_context *smb2, const char *path,
                       smb2_command_cb cb, void *cb_data, void (*free_cb)(void *))
{
        struct smb2_pdu *pdu;

        pdu = _smb2_opendir_async(smb2, path, cb, cb_data, free_cb, 1);
        return pdu;
}

int
smb2_opendir_async(struct smb2_context *smb2, const char *path,
                   smb2_command_cb cb, void *cb_data)
{
        struct smb2_pdu *pdu;

        pdu = _smb2_opendir_async(smb2, path, cb, cb_data, NULL, 0);
        return pdu ? 0 : -1;
}

extern void
free_c_data(struct smb2_context *smb2, struct connect_data *c_data)
{
        if (c_data->auth_data) {
                if (smb2->sec == SMB2_SEC_NTLMSSP) {
                        ntlmssp_destroy_context(c_data->auth_data);
                }
#ifdef HAVE_LIBKRB5
                else {
                        krb5_free_auth_data(c_data->auth_data);
                }
#endif
        }

        if (smb2->connect_data == c_data) {
            smb2->connect_data = NULL;  /* to prevent double-free in smb2_destroy_context */
        }
        free(c_data->utf8_unc);
        free(c_data->utf16_unc);
        free(discard_const(c_data->server));
        free(discard_const(c_data->share));
        free(discard_const(c_data->user));
        free(c_data->mech_types);
        free(c_data->select_ntlmssp);
        free(c_data);
}

static void
tree_connect_cb(struct smb2_context *smb2, int status,
                void *command_data, void *private_data)
{
        struct connect_data *c_data = private_data;

        if (status != SMB2_STATUS_SUCCESS) {
                smb2_close_context(smb2);
                smb2_set_nterror(smb2, status, "Tree Connect failed with (0x%08x) %s. %s",
                               status, nterror_to_str(status),
                               smb2_get_error(smb2));
                c_data->cb(smb2, -nterror_to_errno(status), NULL, c_data->cb_data);
                free_c_data(smb2, c_data);
                return;
        }

        c_data->cb(smb2, 0, NULL, c_data->cb_data);
        free_c_data(smb2, c_data);
}

/* SP800-108 counter mode KDF with HMAC-SHA256. ki_len bytes of the
 * derivation key are used, zero padded to at least 16, and out_len (16 or
 * 32) bytes are derived. */
static void smb2_kdf(const uint8_t *derivation_key, uint32_t derivation_key_len, uint32_t ki_len,
                     const char *label, uint32_t label_len, const char *context, uint32_t context_len,
                     uint8_t *derived_key, uint32_t out_len)
{
        unsigned char nul = 0;
        const uint32_t counter = htobe32(1);
        const uint32_t keylen = htobe32(out_len * 8);
        uint8_t input_key[SMB2_ENC_KEY_SIZE_MAX] = {0};
        HMACContext ctx;
        uint8_t digest[USHAMaxHashSize];

        if (ki_len < SMB2_KEY_SIZE) {
                ki_len = SMB2_KEY_SIZE;
        }
        memcpy(input_key, derivation_key, MIN(ki_len, derivation_key_len));
        hmacReset(&ctx, SHA256, input_key, ki_len);
        hmacInput(&ctx, (unsigned char *)&counter, sizeof(counter));
        hmacInput(&ctx, (unsigned char *)label, label_len);
        hmacInput(&ctx, &nul, 1);
        hmacInput(&ctx, (unsigned char *)context, context_len);
        hmacInput(&ctx, (unsigned char *)&keylen, sizeof(keylen));
        hmacResult(&ctx, digest);
        memcpy(derived_key, digest, out_len);
}

void smb2_derive_key(
    uint8_t     *derivation_key,
    uint32_t    derivation_key_len,
    const char  *label,
    uint32_t    label_len,
    const char  *context,
    uint32_t    context_len,
    uint8_t     derived_key[SMB2_KEY_SIZE]
    )
{
        smb2_kdf(derivation_key, derivation_key_len, SMB2_KEY_SIZE, label, label_len,
                 context, context_len, derived_key, SMB2_KEY_SIZE);
}

/* MS-SMB2 3.2.5.2 */
static void
smb3_init_preauth_hash(struct smb2_context *smb2)
{
        memset(&smb2->preauthhash[0], 0, SMB2_PREAUTH_HASH_SIZE);
}

/* MS-SMB2 3.2.5.2 */
int
smb3_update_preauth_hash(struct smb2_context *smb2, int niov,
                         struct smb2_iovec *iov)
{
        int i;
        USHAContext tctx;

        USHAReset(&tctx, SHA512);
        USHAInput(&tctx, smb2->preauthhash, SMB2_PREAUTH_HASH_SIZE);
        for (i = 0; i < niov; i++) {
                USHAInput(&tctx, iov[i].buf, iov[i].len);
        }
        USHAResult(&tctx, smb2->preauthhash);

        return 0;
}

/*
 * MS-SMB2 3.2.4.2.2.2 and 3.2.4.2.3: a client that requires signing says so.
 * Only the application's own requirement counts: a server that requires
 * signing does not make the client require it. A server sets
 * Session.SigningRequired from this bit (3.3.5.5.3), even for a guest
 * session, which has no key to sign with.
 */
static uint16_t
smb2_request_security_mode(struct smb2_context *smb2)
{
        if (smb2->sign_requested) {
                return smb2->security_mode | SMB2_NEGOTIATE_SIGNING_ENABLED |
                        SMB2_NEGOTIATE_SIGNING_REQUIRED;
        }
        return smb2->security_mode;
}

static void smb2_create_signing_key(struct smb2_context *smb2)
{
        /* Derive the signing key from session key
         * This is based on negotiated protocol
         */
        if (smb2->dialect == SMB2_VERSION_0202 ||
            smb2->dialect == SMB2_VERSION_0210) {
                /* For SMB2 session key is the signing key */
                memcpy(smb2->signing_key,
                       smb2->session_key,
                       MIN(smb2->session_key_size, SMB2_KEY_SIZE));
                /* and the application key */
                memcpy(smb2->application_key,
                       smb2->session_key,
                       MIN(smb2->session_key_size, SMB2_KEY_SIZE));
        } else if (smb2->dialect <= SMB2_VERSION_0302) {
                smb2_derive_key(smb2->session_key,
                                smb2->session_key_size,
                                SMB2AESCMAC,
                                sizeof(SMB2AESCMAC),
                                SmbSign,
                                sizeof(SmbSign),
                                smb2->signing_key);
                smb2_derive_key(smb2->session_key,
                                smb2->session_key_size,
                                SMB2APP,
                                sizeof(SMB2APP),
                                SmbRpc,
                                sizeof(SmbRpc),
                                smb2->application_key);
                smb2_derive_key(smb2->session_key,
                                smb2->session_key_size,
                                SMB2AESCCM,
                                sizeof(SMB2AESCCM),
                                ServerIn,
                                sizeof(ServerIn),
                                smb2->serverin_key);
                smb2_derive_key(smb2->session_key,
                                smb2->session_key_size,
                                SMB2AESCCM,
                                sizeof(SMB2AESCCM),
                                ServerOut,
                                sizeof(ServerOut),
                                smb2->serverout_key);
        } else if (smb2->dialect > SMB2_VERSION_0302) {
                /* MS-SMB2 3.2.5.3.1: AES-256 keys come from the full session key */
                uint32_t ki_len = SMB2_KEY_SIZE, out_len = SMB2_KEY_SIZE;

                if (smb2->cypher == SMB2_ENCRYPTION_AES_256_GCM) {
                        ki_len = MIN(smb2->session_key_size, SMB2_ENC_KEY_SIZE_MAX);
                        out_len = SMB2_ENC_KEY_SIZE_MAX;
                }
                smb2_derive_key(smb2->session_key,
                                smb2->session_key_size,
                                SMBSigningKey,
                                sizeof(SMBSigningKey),
                                (char *)smb2->preauthhash,
                                SMB2_PREAUTH_HASH_SIZE,
                                smb2->signing_key);
                smb2_derive_key(smb2->session_key,
                                smb2->session_key_size,
                                SMBAppKey,
                                sizeof(SMBAppKey),
                                (char *)smb2->preauthhash,
                                SMB2_PREAUTH_HASH_SIZE,
                                smb2->application_key);
                smb2_kdf(smb2->session_key, smb2->session_key_size, ki_len,
                         SMBC2SCipherKey, sizeof(SMBC2SCipherKey),
                         (char *)smb2->preauthhash, SMB2_PREAUTH_HASH_SIZE,
                         smb2->serverin_key, out_len);
                smb2_kdf(smb2->session_key, smb2->session_key_size, ki_len,
                         SMBS2CCipherKey, sizeof(SMBS2CCipherKey),
                         (char *)smb2->preauthhash, SMB2_PREAUTH_HASH_SIZE,
                         smb2->serverout_key, out_len);
        }
}

static void
set_unsigned_session_error(struct smb2_context *smb2,
                           struct smb2_session_setup_reply *rep)
{
        smb2_set_error(smb2, "Signing is required by the client but the "
                       "server gave %s session that is not signed. "
                       "Connect without \"sign\" to accept an unsigned "
                       "session.",
                       (rep->session_flags & SMB2_SESSION_FLAG_IS_GUEST) ?
                       "a guest" : "an anonymous");
}

static void
session_setup_cb(struct smb2_context *smb2, int status,
                 void *command_data, void *private_data)
{
        struct connect_data *c_data = private_data;
        struct smb2_session_setup_reply *rep = command_data;
        struct smb2_tree_connect_request req;
        struct smb2_pdu *pdu;
        int guest_or_anon;
        int ret;

        if (status == SMB2_STATUS_MORE_PROCESSING_REQUIRED &&
            rep->security_buffer) {
                /* Every leg has a timeout of its own, so a server that
                 * always wants another one would keep us here forever. */
                if (++c_data->session_setup_legs > SMB2_MAX_SESSION_SETUP_LEGS) {
                        smb2_close_context(smb2);
                        smb2_set_error(smb2, "session setup needs more than %d legs",
                                       SMB2_MAX_SESSION_SETUP_LEGS);
                        c_data->cb(smb2, -EACCES, NULL, c_data->cb_data);
                        free_c_data(smb2, c_data);
                        return;
                }
                smb3_update_preauth_hash(smb2, smb2->in.niov - 1, &smb2->in.iov[1]);
                if ((ret = send_session_setup_request(
                                smb2, c_data, rep->security_buffer,
                                rep->security_buffer_length)) < 0) {
                        smb2_close_context(smb2);
                        c_data->cb(smb2, ret, NULL, c_data->cb_data);
                        free_c_data(smb2, c_data);
                        return;
                }
                return;
        } else if (status != SMB2_STATUS_SUCCESS) {
                smb2_close_context(smb2);
                smb2_set_nterror(smb2, status, "Session setup failed with (0x%08x) %s",
                                status, nterror_to_str(status));
                c_data->cb(smb2, -nterror_to_errno(status), NULL,
                                c_data->cb_data);
                free_c_data(smb2, c_data);
                return;
        }
        smb2->previous_session_id = 0;

        if (smb2->seal_requested != SMB2_SEAL_NONE &&
            (rep->session_flags & SMB2_SESSION_FLAG_IS_ENCRYPT_DATA)) {
                if (smb2->dialect < SMB2_VERSION_0300) {
                        smb2_close_context(smb2);
                        smb2_set_error(smb2, "Server requires encryption on "
                                       "dialect 0x%04x, which has no "
                                       "encryption", smb2->dialect);
                        c_data->cb(smb2, -EACCES, NULL, c_data->cb_data);
                        free_c_data(smb2, c_data);
                        return;
                }
                smb2->seal = 1;
                smb2->sign = 0;
        }

        /*
         * A guest or anonymous session need not have a key to sign with, but
         * it can: a server may map a user that did authenticate to guest. So
         * what counts is whether the server signed this, the final reply.
         * IS_NULL is optional and Samba does not set it, but we know when we
         * asked for an anonymous session.
         */
        if (rep->session_flags & SMB2_SESSION_FLAG_IS_GUEST) {
                smb2->is_guest = 1;
        }
        if (rep->session_flags & SMB2_SESSION_FLAG_IS_NULL) {
                smb2->is_anonymous = 1;
        }
        guest_or_anon = smb2->is_guest || smb2->is_anonymous;
        if (guest_or_anon && !smb2->sign_requested &&
            !(smb2->hdr.flags & SMB2_FLAGS_SIGNED)) {
                smb2->sign = 0;
        }

#ifdef HAVE_LIBKRB5
       if (smb2->sec == SMB2_SEC_KRB5 ||
           smb2->sec == SMB2_SEC_IAKERB) {
                /* For NTLM the status will be
                 * SMB2_STATUS_MORE_PROCESSING_REQUIRED and a second call to
                 * gss_init_sec_context will complete the gss session.
                 * But for krb5 a second call to gss_init_sec_context is
                 * required if GSS_C_MUTUAL_FLAG is set.
                 *
                 * At this point SMB2 layer reported success already, so we
                 * ignore krb5 errors.
                 */
                if (krb5_session_request(smb2, c_data->auth_data,
                                         rep->security_buffer,
                                         rep->security_buffer_length) < 0 &&
                    smb2->sec == SMB2_SEC_IAKERB) {
                        /* the acceptor's SPNEGO mechListMIC did not verify */
                        smb2_close_context(smb2);
                        c_data->cb(smb2, -EACCES, NULL, c_data->cb_data);
                        free_c_data(smb2, c_data);
                        return;
                }
       }
#endif


        if (smb2->sign || smb2->seal || smb2->dialect == SMB2_VERSION_0311) {
                uint8_t zero_key[SMB2_KEY_SIZE] = {0};
                int have_valid_session_key = 1;

                if (smb2->sec == SMB2_SEC_NTLMSSP) {
                        if (ntlmssp_get_session_key(c_data->auth_data,
                                                    &smb2->session_key,
                                                    &smb2->session_key_size) < 0) {
                                have_valid_session_key = 0;
                        }
                }
#ifdef HAVE_LIBKRB5
                else {
                        if (krb5_session_get_session_key(smb2, c_data->auth_data) < 0) {
                                have_valid_session_key = 0;
                        }
                }
#endif
                /* check if the session key is proper */
                if (smb2->session_key == NULL || memcmp(smb2->session_key, zero_key, SMB2_KEY_SIZE) == 0) {
                        have_valid_session_key = 0;
                }
                if (smb2->sign && have_valid_session_key == 0) {
                        smb2_close_context(smb2);
                        if (guest_or_anon && smb2->sign_requested) {
                                set_unsigned_session_error(smb2, rep);
                        } else {
                                smb2_set_error(smb2, "Signing required by server. Session "
                                               "Key is not available %s",
                                               smb2_get_error(smb2));
                        }
                        c_data->cb(smb2, -EACCES, NULL, c_data->cb_data);
                        free_c_data(smb2, c_data);
                        return;
                }

                smb2_create_signing_key(smb2);
                if (smb2->dialect >= SMB2_VERSION_0300) {
                        smb2->enc_keys_ready = 1;
                }

                /*
                 * This is the final leg of session setup, the first message
                 * the server can sign. If signing is in effect it must be
                 * signed: the SMB2_FLAGS_SIGNED bit is part of the header we
                 * are authenticating, so letting a cleared bit mean "no
                 * signature to check" would let an attacker on the path strip
                 * it and skip verification. See MS-SMB2 3.2.5.3.1.
                 */
                if (smb2->sign && !(smb2->hdr.flags & SMB2_FLAGS_SIGNED)) {
                        smb2_close_context(smb2);
                        if (guest_or_anon && smb2->sign_requested) {
                                set_unsigned_session_error(smb2, rep);
                        } else {
                                smb2_set_error(smb2, "Session setup reply is not "
                                               "signed but signing is required");
                        }
                        c_data->cb(smb2, -EACCES, NULL, c_data->cb_data);
                        free_c_data(smb2, c_data);
                        return;
                }

                if (smb2->hdr.flags & SMB2_FLAGS_SIGNED) {
                        uint8_t signature[16] _U_;

                        memcpy(&signature[0], &smb2->in.iov[1].buf[48], 16);
                        if (smb2_calc_signature(smb2, &smb2->in.iov[1].buf[48],
                                                &smb2->in.iov[1],
                                                smb2->in.niov - 1) < 0) {
                                smb2_close_context(smb2);
                                c_data->cb(smb2, -EINVAL, NULL, c_data->cb_data);
                                free_c_data(smb2, c_data);
                                return;
                        }
                        if (memcmp(&signature[0], &smb2->in.iov[1].buf[48], 16)) {
                                smb2_close_context(smb2);
                                smb2_set_error(smb2, "Wrong signature in received "
                                               "PDU");
                                c_data->cb(smb2, -EINVAL, NULL, c_data->cb_data);
                                free_c_data(smb2, c_data);
                                return;
                        }
                }
        }

        memset(&req, 0, sizeof(struct smb2_tree_connect_request));
        req.flags       = 0;
        req.path_length = 2 * c_data->utf16_unc->len;
        req.path        = c_data->utf16_unc->val;

        if (!smb2->passthrough) {
                pdu = smb2_cmd_tree_connect_async(smb2, &req, tree_connect_cb, c_data);
                if (pdu == NULL) {
                        smb2_close_context(smb2);
                        c_data->cb(smb2, -ENOMEM, NULL, c_data->cb_data);
                        free_c_data(smb2, c_data);
                        return;
                }
                smb2_queue_pdu(smb2, pdu);
                if (smb2->queue_rejected) {
                        smb2_close_context(smb2);
                        c_data->cb(smb2, -EIO, NULL, c_data->cb_data);
                        free_c_data(smb2, c_data);
                        return;
                }
        }
        else {
                /* if user wants raw data she probably doesnt want us to
                 * do an implicit tree-connect, so just end here
                 */
                c_data->cb(smb2, 0, NULL, c_data->cb_data);
                free_c_data(smb2, c_data);
        }
}

/* Returns 0 for success and -errno for failure */
static int
send_session_setup_request(struct smb2_context *smb2,
                           struct connect_data *c_data,
                           unsigned char *buf, int len)
{
        struct smb2_pdu *pdu;
        struct smb2_session_setup_request req;

        /* Session setup request. */
        memset(&req, 0, sizeof(struct smb2_session_setup_request));
        req.security_mode = (uint8_t)smb2_request_security_mode(smb2);
        req.previous_session_id = smb2->previous_session_id;

        if (smb2->sec == SMB2_SEC_NTLMSSP) {
                if (ntlmssp_generate_blob(NULL, smb2, time(NULL), c_data->auth_data,
                                          buf, len,
                                          &req.security_buffer,
                                          &req.security_buffer_length) < 0) {
                        smb2_close_context(smb2);
                        return -1;
                }
        }
#ifdef HAVE_LIBKRB5
        else {
                if (krb5_session_request(smb2, c_data->auth_data,
                                         buf, len) < 0) {
                        smb2_close_context(smb2);
                        return -1;
                }
                req.security_buffer_length =
                        krb5_get_output_token_length(c_data->auth_data);
                req.security_buffer =
                        krb5_get_output_token_buffer(c_data->auth_data);
        }
#endif

        pdu = smb2_cmd_session_setup_async(smb2, &req,
                                           session_setup_cb, c_data);
        if (pdu == NULL) {
                smb2_close_context(smb2);
                return -ENOMEM;
        }
        pdu->update_preauth_hash = 1;
        smb2_queue_pdu(smb2, pdu);
        if (smb2->queue_rejected) {
                return -EIO;
        }

        return 0;
}

static void
negotiate_cb(struct smb2_context *smb2, int status,
             void *command_data, void *private_data)
{
        struct connect_data *c_data = private_data;
        struct smb2_negotiate_reply *rep = command_data;
        uint32_t spnego_mechs;
        int ret;

        smb3_update_preauth_hash(smb2, smb2->in.niov - 1, &smb2->in.iov[1]);

        if (status != SMB2_STATUS_SUCCESS) {
                smb2_close_context(smb2);
                smb2_set_nterror(smb2, status, "Negotiate failed with (0x%08x) %s. %s",
                               status, nterror_to_str(status),
                               smb2_get_error(smb2));
                /* calls connect_cb */
                c_data->cb(smb2, -nterror_to_errno(status), NULL,
                           c_data->cb_data);
                free_c_data(smb2, c_data);
                return;
        }

        /* update the context with the server capabilities */
        if (rep->dialect_revision > SMB2_VERSION_0202) {
                if (rep->capabilities & SMB2_GLOBAL_CAP_LARGE_MTU) {
                        smb2->supports_multi_credit = 1;
                }
        }

        smb2->max_transact_size = rep->max_transact_size;
        /* A forged negotiate reply should not turn into 4 GiB caller
         * buffers; clamp to the largest multi-credit charge (128 credits
         * of 64 KiB). */
        smb2->max_read_size     = rep->max_read_size < 8 * 1024 * 1024 ?
                rep->max_read_size : 8 * 1024 * 1024;
        smb2->max_write_size    = rep->max_write_size < 8 * 1024 * 1024 ?
                rep->max_write_size : 8 * 1024 * 1024;
#ifdef HAVE_LIBRDMACM
        if (smb2->rdma) {
                smb2_rdma_cap_io_sizes(smb2);
        }
#endif
        smb2->dialect           = rep->dialect_revision;
        smb2->cypher            = rep->cypher;

        /*
         * We used to hard-fail here if smb2->seal was requested and
         * rep->capabilities lacked SMB2_GLOBAL_CAP_ENCRYPTION, but that bit
         * is not a reliable signal in practice: e.g. Samba configured with
         * "server smb encrypt = desired" supports per-share encryption
         * (signalled later via share/session flags, same as the MAYBE
         * auto-detect below) without setting this connection-wide
         * capability bit in its negotiate reply. smb2->seal is already
         * forced on for SMB2_SEAL_MUST, so every PDU from here on is still
         * sealed on the wire; we just no longer abort the connection based
         * on this bit alone.
         *
         * Without that bit and without a cipher there is no encryption at
         * all, see below.
         */

        if (smb2->seal_requested == SMB2_SEAL_MUST &&
            smb2->dialect < SMB2_VERSION_0300) {
                smb2_set_error(smb2, "Encryption required but the server "
                               "negotiated dialect 0x%04x, which has no "
                               "encryption", smb2->dialect);
                smb2_close_context(smb2);
                c_data->cb(smb2, -EACCES, NULL, c_data->cb_data);
                free_c_data(smb2, c_data);
                return;
        }

        /*
         * On 3.1.1 the server names a cipher, on 3.0 and 3.0.2 it sets the
         * capability. We only parse the contexts of a reply that has a
         * security buffer: let the others through.
         */
        if (smb2->seal_requested == SMB2_SEAL_MUST &&
            rep->cypher == 0 &&
            !(rep->capabilities & SMB2_GLOBAL_CAP_ENCRYPTION) &&
            (rep->dialect_revision < SMB2_VERSION_0311 ||
             rep->negotiate_context_count == 0 ||
             rep->security_buffer_length > 0)) {
                smb2_set_error(smb2, "Encryption required but the server "
                               "offers none on dialect 0x%04x",
                               smb2->dialect);
                smb2_close_context(smb2);
                c_data->cb(smb2, -EACCES, NULL, c_data->cb_data);
                free_c_data(smb2, c_data);
                return;
        }

        if (smb2->sign &&
            !(rep->security_mode & SMB2_NEGOTIATE_SIGNING_ENABLED)) {
                smb2_set_error(smb2, "Signing requested but server "
                               "does not support signing.");
                smb2_close_context(smb2);
                c_data->cb(smb2, -ENOMEM, NULL, c_data->cb_data);
                free_c_data(smb2, c_data);
                return;
        }

        if (rep->security_mode & SMB2_NEGOTIATE_SIGNING_REQUIRED) {
                smb2->sign = 1;
        }

        /*
         * Do not disable signing here even if smb2->seal is already true
         * (SMB2_SEAL_MUST): actual sealing can't start until session_setup_cb()
         * derives the encryption keys from the completed authentication
         * exchange (smb2_allocate_pdu() never seals SESSION_SETUP/NEGOTIATE
         * PDUs), so session setup still needs whatever signing the server
         * just negotiated. Disabling signing prematurely here left session
         * setup completely unprotected and made servers that expect it
         * signed reject/drop the connection. See session_setup_cb() for
         * where signing actually gets disabled, once sealing is real.
         */

        /* if there is a gssapi blob in the reply, parse it to determine which
         * mechanisms are supported if caller hasn't explicitly set security
         */
        spnego_mechs = 0;
        if (smb2->is_anonymous) {
                smb2->sec = SMB2_SEC_NTLMSSP;
        }
        if (smb2->sec == SMB2_SEC_UNDEFINED &&
                        rep->security_buffer && rep->security_buffer_length) {
                smb2_spnego_unwrap_gssapi(smb2, rep->security_buffer,
                        rep->security_buffer_length, 1,
                        NULL, &spnego_mechs);
#ifdef HAVE_LIBKRB5
                if (spnego_mechs & SPNEGO_MECHANISM_KRB5) {
                        smb2->sec = SMB2_SEC_KRB5;
                }
#endif
                if (smb2->sec == SMB2_SEC_UNDEFINED &&
                                (spnego_mechs & SPNEGO_MECHANISM_NTLMSSP)) {
                        smb2->sec = SMB2_SEC_NTLMSSP;
                }
        }
        if (smb2->sec == SMB2_SEC_UNDEFINED) {
#ifdef HAVE_LIBKRB5
                smb2->sec = SMB2_SEC_KRB5;
#else
                smb2->sec = SMB2_SEC_NTLMSSP;
#endif
        }

        if (smb2->sec == SMB2_SEC_NTLMSSP) {
                c_data->auth_data = ntlmssp_init_context(smb2->user,
                                                         smb2->password,
                                                         smb2->domain,
                                                         smb2->workstation,
                                                         smb2->client_challenge);
        }
#ifdef HAVE_LIBKRB5
        else {
                c_data->auth_data = krb5_negotiate_reply(smb2,
                                                         c_data->server,
                                                         smb2->domain,
                                                         c_data->user,
                                                         smb2->password);
                /*
                 * If Kerberos cannot be initialized (no realm, no creds, …)
                 * but the server also offered NTLMSSP, fall back so guest and
                 * password auth still work. Without this the client closes
                 * after negotiate and never sends SessionSetup.
                 */
                if (c_data->auth_data == NULL &&
                    smb2->sec != SMB2_SEC_IAKERB &&
                    (spnego_mechs & SPNEGO_MECHANISM_NTLMSSP)) {
                        smb2_set_error(smb2, "");
                        smb2->sec = SMB2_SEC_NTLMSSP;
                        c_data->auth_data = ntlmssp_init_context(
                                                         smb2->user,
                                                         smb2->password,
                                                         smb2->domain,
                                                         smb2->workstation,
                                                         smb2->client_challenge);
                }
        }
#endif
        if (c_data->auth_data == NULL) {
                smb2_close_context(smb2);
                c_data->cb(smb2, -ENOMEM, NULL, c_data->cb_data);
                free_c_data(smb2, c_data);
                return;
        }

        if ((ret = send_session_setup_request(smb2, c_data, NULL, 0)) < 0) {
                smb2_close_context(smb2);
                c_data->cb(smb2, ret, NULL, c_data->cb_data);
                free_c_data(smb2, c_data);
                return;
        }
}

static void
connect_cb(struct smb2_context *smb2, int status,
           void *command_data _U_, void *private_data)
{
        struct connect_data *c_data = private_data;
        struct smb2_negotiate_request req;
        struct smb2_pdu *pdu;

        if (status != 0) {
                smb2_set_error(smb2, "Socket connect failed with %d",
                               status);
                c_data->cb(smb2, -status, NULL, c_data->cb_data);
                free_c_data(smb2, c_data);
                return;
        }

        memset(&req, 0, sizeof(struct smb2_negotiate_request));
        req.capabilities = SMB2_GLOBAL_CAP_LARGE_MTU;
        /*
         * Advertise encryption capability unless the caller explicitly
         * disabled it (SMB2_SEAL_NONE). This covers both SMB2_SEAL_MUST
         * (caller wants encryption and negotiate_cb() will fail the
         * connection if the server doesn't reciprocate) and the default
         * SMB2_SEAL_MAYBE (advertise it so a share that mandates
         * encryption can still be used via smb2-cmd-tree-connect.c's
         * auto-detect, but tolerate a server that doesn't support it).
         */
        if (smb2->seal_requested != SMB2_SEAL_NONE &&
            (smb2->version == SMB2_VERSION_ANY  ||
             smb2->version == SMB2_VERSION_ANY3 ||
             smb2->version == SMB2_VERSION_0300 ||
             smb2->version == SMB2_VERSION_0302 ||
             smb2->version == SMB2_VERSION_0311)) {
                req.capabilities |= SMB2_GLOBAL_CAP_ENCRYPTION;
        }
        req.security_mode = smb2_request_security_mode(smb2);
        switch (smb2->version) {
        case SMB2_VERSION_ANY:
#ifdef HAVE_LIBRDMACM
                /* SMB2 over RDMA needs dialect 3.0 or later */
                if (smb2->rdma) {
                        req.dialect_count = 3;
                        req.dialects[0] = SMB2_VERSION_0300;
                        req.dialects[1] = SMB2_VERSION_0302;
                        req.dialects[2] = SMB2_VERSION_0311;
                        break;
                }
#endif
                req.dialect_count = 5;
                req.dialects[0] = SMB2_VERSION_0202;
                req.dialects[1] = SMB2_VERSION_0210;
                req.dialects[2] = SMB2_VERSION_0300;
                req.dialects[3] = SMB2_VERSION_0302;
                req.dialects[4] = SMB2_VERSION_0311;
                break;
        case SMB2_VERSION_ANY2:
                req.dialect_count = 2;
                req.dialects[0] = SMB2_VERSION_0202;
                req.dialects[1] = SMB2_VERSION_0210;
                break;
        case SMB2_VERSION_ANY3:
                req.dialect_count = 3;
                req.dialects[0] = SMB2_VERSION_0300;
                req.dialects[1] = SMB2_VERSION_0302;
                req.dialects[2] = SMB2_VERSION_0311;
                break;
        case SMB2_VERSION_0202:
        case SMB2_VERSION_0210:
        case SMB2_VERSION_0300:
        case SMB2_VERSION_0302:
        case SMB2_VERSION_0311:
                req.dialect_count = 1;
                req.dialects[0] = smb2->version;
                break;
        }

        memcpy(req.client_guid, smb2_get_client_guid(smb2), SMB2_GUID_SIZE);

        smb3_init_preauth_hash(smb2);
        pdu = smb2_cmd_negotiate_async(smb2, &req, negotiate_cb, c_data);
        if (pdu == NULL) {
                c_data->cb(smb2, -ENOMEM, NULL, c_data->cb_data);
                free_c_data(smb2, c_data);
                return;
        }
        pdu->update_preauth_hash = 1;
        smb2_queue_pdu(smb2, pdu);
        if (smb2->queue_rejected) {
                c_data->cb(smb2, -EIO, NULL, c_data->cb_data);
                free_c_data(smb2, c_data);
        }
}

int
smb2_connect_share_async(struct smb2_context *smb2,
                         const char *server,
                         const char *share, const char *user,
                         smb2_command_cb cb, void *cb_data)
{
        struct connect_data *c_data;
        int err;

        if (smb2 == NULL) {
                return -EINVAL;
        }

        if (smb2->server != NULL) {
                free(discard_const(smb2->server));
                smb2->server = NULL;
        }
        if (server == NULL) {
                smb2_set_error(smb2, "No server name provided");
                return -EINVAL;
        }
        if (share == NULL) {
                smb2_set_error(smb2, "No share name provided");
                return -EINVAL;
        }
        smb2->server = strdup(server);
        if (smb2->server == NULL) {
                return -ENOMEM;
        }

        if (smb2->share) {
                free(discard_const(smb2->share));
        }
        smb2->share = strdup(share);
        if (smb2->share == NULL) {
                return -ENOMEM;
        }

        if (user) {
                smb2_set_user(smb2, user);
        }
        smb2->is_guest = 0;
        smb2->is_anonymous = smb2->anonymous_requested ||
                (smb2->user && smb2->user[0] == '\0' &&
                 (smb2->sec == SMB2_SEC_UNDEFINED ||
                  smb2->sec == SMB2_SEC_NTLMSSP));
        if (smb2->is_anonymous && smb2->sign_requested) {
                smb2_set_error(smb2, "An anonymous session can not be signed. "
                               "Connect without \"sign\", or as a user.");
                return -EINVAL;
        }
        c_data = calloc(1, sizeof(struct connect_data));
        if (c_data == NULL) {
                smb2_set_error(smb2, "Failed to allocate connect_data");
                return -ENOMEM;
        }
        c_data->server = strdup(smb2->server);
        if (c_data->server == NULL) {
                free_c_data(smb2, c_data);
                smb2_set_error(smb2, "Failed to strdup(server)");
                return -ENOMEM;
        }
        c_data->share = strdup(smb2->share);
        if (c_data->share == NULL) {
                free_c_data(smb2, c_data);
                smb2_set_error(smb2, "Failed to strdup(share)");
                return -ENOMEM;
        }
        if (smb2->user == NULL && !smb2->is_anonymous) {
                free_c_data(smb2, c_data);
                smb2_set_error(smb2, "smb2->user is NULL");
                return -ENOMEM;
        }
        c_data->user = strdup(smb2->is_anonymous ? "" : smb2->user);
        if (c_data->user == NULL) {
                free_c_data(smb2, c_data);
                smb2_set_error(smb2, "Failed to strdup(user)");
                return -ENOMEM;
        }
        if (asprintf(&c_data->utf8_unc, "\\\\%s\\%s", c_data->server,
                     c_data->share) < 0) {
                free_c_data(smb2, c_data);
                smb2_set_error(smb2, "Failed to allocate unc string.");
                return -ENOMEM;
        }

        c_data->utf16_unc = smb2_utf8_to_utf16(c_data->utf8_unc);
        if (c_data->utf16_unc == NULL) {
                smb2_set_error(smb2, "Count not convert UNC:[%s] into UTF-16",
                               c_data->utf8_unc);
                free_c_data(smb2, c_data);
                return -ENOMEM;
        }

        c_data->cb = cb;
        c_data->cb_data = cb_data;

        err = smb2_connect_async(smb2, server, connect_cb, c_data);
        if (err != 0) {
                free_c_data(smb2, c_data);
                return err;
        }

        return 0;
}

void
free_smb2fh(struct smb2_context *smb2 _U_, struct smb2fh *fh)
{
        if (fh->prev) {
                *fh->prev = fh->next;
        }
        if (fh->next) {
                fh->next->prev = fh->prev;
        }
        free(fh->path);
        free(fh);
}

/*
 * Turn posix open() flags into the fields of an SMB2 create request.
 */
static void
open_flags_to_create_request(struct smb2_create_request *req,
                             const char *path, int flags,
                             uint8_t oplock_level)
{
        uint32_t desired_access = 0;
        uint32_t create_disposition = 0;
        uint32_t create_options = 0;
        uint32_t file_attributes = 0;

        /* Create disposition */
        if (flags & O_CREAT) {
                if (flags & O_EXCL) {
                        create_disposition = SMB2_FILE_CREATE;
                } else if(flags & O_TRUNC) {
                        create_disposition = SMB2_FILE_OVERWRITE_IF;
                } else {
                        create_disposition = SMB2_FILE_OPEN_IF;
                }
        } else {
                if (flags & O_TRUNC) {
                        create_disposition = SMB2_FILE_OVERWRITE;
                } else {
                        create_disposition = SMB2_FILE_OPEN;
                }
        }

        /* desired access */
        switch (flags & O_ACCMODE) {
                case O_RDWR:
                case O_WRONLY:
                        desired_access |= SMB2_FILE_WRITE_DATA |
                                SMB2_FILE_WRITE_EA |
                                SMB2_FILE_WRITE_ATTRIBUTES;
                        if ((flags & O_ACCMODE) == O_WRONLY)
                                break;
                case O_RDONLY:
                        desired_access |= SMB2_FILE_READ_DATA |
                                SMB2_FILE_READ_EA |
                                SMB2_FILE_READ_ATTRIBUTES;
                        break;
        }

#ifdef O_DIRECTORY
        if (flags & O_DIRECTORY) {
                flags |= SMB2_O_DIRECTORY;
        }
#endif
        create_options |= (flags & SMB2_O_DIRECTORY) ?
                SMB2_FILE_DIRECTORY_FILE : SMB2_FILE_NON_DIRECTORY_FILE;

        if (flags & O_SYNC) {
                desired_access |= SMB2_SYNCHRONIZE;
                create_options |= SMB2_FILE_NO_INTERMEDIATE_BUFFERING;
        }

        memset(req, 0, sizeof(struct smb2_create_request));
        req->requested_oplock_level = oplock_level;
        req->impersonation_level = SMB2_IMPERSONATION_IMPERSONATION;
        req->desired_access = desired_access;
        req->file_attributes = file_attributes;
        req->share_access = SMB2_FILE_SHARE_READ | SMB2_FILE_SHARE_WRITE;
        if (flags & SMB2_O_DIRECTORY) {
                /* listing or watching it must not block a rename or delete */
                req->share_access |= SMB2_FILE_SHARE_DELETE;
        }
        req->create_disposition = create_disposition;
        req->create_options = create_options;
        req->name = path;
}

/*
 * Follow at most this many links before giving up, so that a loop on the
 * server can not spin us forever.
 */
#define SMB2_MAX_SYMLINK_HOPS 8

/*
 * The server stopped on a symlink while resolving path. Work out the
 * path that the link points at so that we can try that instead.
 *
 * Returns a newly allocated path, or NULL if we can not follow this link,
 * in which case the error string says why.
 */
static char *
symlink_error_target(struct smb2_context *smb2, const char *path,
                     struct smb2_error_reply *rep)
{
        struct smb2_symlink_error_response sl;
        struct smb2_iovec vec;
        struct smb2_utf16 *u16 = NULL;
        const char *prefix = NULL, *unparsed = NULL;
        char *target = NULL;
        void *memctx;
        size_t unparsed_units;
        int parsed, cut;

        if (rep == NULL || rep->error_data == NULL || rep->byte_count < 8) {
                smb2_set_error(smb2, "No symlink data in the error reply");
                return NULL;
        }

        vec.buf = rep->error_data;
        vec.len = rep->byte_count;
        vec.free = NULL;

        /*
         * From 3.1.1 on the error data is wrapped in an error context,
         * which is a length and an id followed by the data itself.
         */
        if (rep->error_context_count) {
                if (vec.len < 8) {
                        smb2_set_error(smb2, "Truncated error context");
                        return NULL;
                }
                vec.buf += 8;
                vec.len -= 8;
        }

        memctx = smb2_alloc_init(smb2, 1);
        if (memctx == NULL) {
                return NULL;
        }
        memset(&sl, 0, sizeof(sl));
        if (smb2_decode_symlink_error_response(smb2, memctx, &sl, &vec)) {
                smb2_free_data(smb2, memctx);
                return NULL;
        }

        if (!(sl.flags & SMB2_SYMLINK_FLAG_RELATIVE)) {
                /*
                 * An absolute target names a path in the servers own
                 * namespace, such as \??\C:\dir, and we have no way to
                 * tell where, or even whether, that lands inside the share.
                 */
                smb2_set_error(smb2, "Can not follow the absolute symlink "
                               "to %s", sl.printname);
                smb2_free_data(smb2, memctx);
                return NULL;
        }

        /*
         * unparsed_path_length counts the utf16 bytes at the end of the
         * path that the server never looked at, so do the splitting in
         * utf16 rather than trying to count utf8 bytes.
         */
        u16 = smb2_utf8_to_utf16(path);
        if (u16 == NULL) {
                smb2_set_error(smb2, "Could not convert path into UTF-16");
                smb2_free_data(smb2, memctx);
                return NULL;
        }
        unparsed_units = sl.unparsed_path_length / 2;
        if (unparsed_units > (size_t)u16->len) {
                smb2_set_error(smb2, "Server unparsed path length is longer "
                               "than the path we sent");
                goto out;
        }
        parsed = u16->len - (int)unparsed_units;

        /*
         * The parsed part ends with the link itself. Drop that component,
         * keeping the separator, and the substitute name goes in its place.
         */
        for (cut = parsed; cut > 0; cut--) {
                uint16_t ch = le16toh(u16->val[cut - 1]);

                if (ch == '/' || ch == '\\') {
                        break;
                }
        }

        prefix = smb2_utf16_to_utf8(u16->val, cut);
        unparsed = smb2_utf16_to_utf8(&u16->val[parsed], unparsed_units);
        if (prefix == NULL || unparsed == NULL) {
                smb2_set_error(smb2, "Could not convert path into UTF-8");
                goto out;
        }

        target = malloc(strlen(prefix) + strlen(sl.subname) +
                        strlen(unparsed) + 1);
        if (target == NULL) {
                smb2_set_error(smb2, "Failed to allocate symlink target");
                goto out;
        }
        sprintf(target, "%s%s%s", prefix, sl.subname, unparsed);

 out:
        free(discard_const(prefix));
        free(discard_const(unparsed));
        free(u16);
        smb2_free_data(smb2, memctx);

        return target;
}

static void open_cb(struct smb2_context *smb2, int status,
                    void *command_data, void *private_data);

/*
 * Reissue the create against fh->path, which is the target of a symlink
 * we just walked into.
 */
static int
open_retry(struct smb2_context *smb2, struct smb2fh *fh)
{
        struct smb2_create_request req;
        struct smb2_pdu *pdu;

        open_flags_to_create_request(&req, fh->path, fh->flags,
                                     SMB2_OPLOCK_LEVEL_NONE);

        pdu = smb2_cmd_create_async(smb2, &req, open_cb, fh);
        if (pdu == NULL) {
                smb2_set_error(smb2, "Failed to create create command");
                return -1;
        }
        smb2_set_tree_id_for_pdu(smb2, pdu, file_handle_tree_id(smb2, fh));
        pdu->close_if_late = 1;
        smb2_queue_pdu(smb2, pdu);
        if (smb2->queue_rejected) {
                return -1;
        }

        return 0;
}

/* The caller freed the open pdu before its callback ran */
static void
open_cancelled(void *private_data)
{
        struct smb2fh *fh = private_data;

        if (fh->cancel_free_cb) {
                fh->cancel_free_cb(fh->cb_data);
        }
        free_smb2fh(NULL, fh);
}

static void
open_cb(struct smb2_context *smb2, int status,
        void *command_data, void *private_data)
{
        struct smb2fh *fh = private_data;
        struct smb2_create_reply *rep = command_data;

        if (status == SMB2_STATUS_PENDING) {
                return;
        }
        /* Completed: freeing the caller's pdu no longer cancels */
        if (fh->cancel_pdu) {
                fh->cancel_pdu->free_cb = NULL;
                fh->cancel_pdu = NULL;
        }

        if (status == SMB2_STATUS_STOPPED_ON_SYMLINK && fh->path) {
                char *target;

                if (fh->symlink_hops >= SMB2_MAX_SYMLINK_HOPS) {
                        smb2_set_error(smb2, "Too many levels of symbolic "
                                       "links while opening %s", fh->path);
                        fh->cb(smb2, -ELOOP, NULL, fh->cb_data);
                        free_smb2fh(smb2, fh);
                        return;
                }
                target = symlink_error_target(smb2, fh->path, command_data);
                if (target) {
                        free(fh->path);
                        fh->path = target;
                        fh->symlink_hops++;
                        if (open_retry(smb2, fh) == 0) {
                                return;
                        }
                        fh->cb(smb2, -EIO, NULL, fh->cb_data);
                        free_smb2fh(smb2, fh);
                        return;
                }
                /*
                 * We could not work out where the link went. Report that
                 * rather than the bare STOPPED_ON_SYMLINK.
                 */
                fh->cb(smb2, -nterror_to_errno(status), NULL, fh->cb_data);
                free_smb2fh(smb2, fh);
                return;
        }

        if (status != SMB2_STATUS_SUCCESS) {
                smb2_set_nterror(smb2, status, "Open failed with (0x%08x) %s.",
                               status, nterror_to_str(status));
                fh->cb(smb2, -nterror_to_errno(status), NULL, fh->cb_data);
                free_smb2fh(smb2, fh);
                return;
        }

        memcpy(fh->file_id, rep->file_id, SMB2_FD_SIZE);
        fh->end_of_file = rep->end_of_file;
        fh->cb(smb2, 0, fh, fh->cb_data);
}

static struct smb2_pdu *
_smb2_open_async_with_oplock_or_lease(struct smb2_context *smb2, const char *path, int flags,
                uint8_t oplock_level, uint32_t lease_state, smb2_lease_key lease_key,
                smb2_command_cb cb, void *cb_data, void (*free_cb)(void *),
                int caller_frees_pdu)
{
        struct smb2fh *fh;
        struct smb2_create_request req;
        struct smb2_pdu *pdu;
        struct smb2_iovec iov;

        if (smb2 == NULL) {
                return NULL;
        }

        fh = calloc(1, sizeof(struct smb2fh));
        if (fh == NULL) {
                smb2_set_error(smb2, "Failed to allocate smbfh");
                return NULL;
        }

        fh->cb = cb;
        fh->cb_data = cb_data;
        fh->flags = flags;
        smb2_track_fh(smb2, fh);

        /*
         * An open that asked for a lease can not be retried behind the
         * caller's back, since the retry would silently drop the lease
         * request, so those are left to report the symlink as an error.
         */
        if (!lease_state) {
                fh->path = strdup(path);
                if (fh->path == NULL) {
                        smb2_set_error(smb2, "Failed to allocate path");
                        free_smb2fh(smb2, fh);
                        return NULL;
                }
        }

        open_flags_to_create_request(&req, path, flags, oplock_level);

        if (lease_state && lease_key) {
                req.create_context_length = SMB2_CREATE_REQUEST_LEASE_SIZE + 24;
                req.create_context = calloc(1, SMB2_CREATE_REQUEST_LEASE_SIZE + 24);
                if (req.create_context == NULL) {
                        smb2_set_error(smb2, "Failed to allocate lease context");
                        free_smb2fh(smb2, fh);
                        return NULL;
                }
                iov.buf = req.create_context;
                iov.len = req.create_context_length;
                smb2_set_uint32(&iov, 0, 0);    /* chain offset */
                smb2_set_uint16(&iov, 4, 16);   /* tag offset */
                smb2_set_uint16(&iov, 6, 4);    /* tag length lo */
                smb2_set_uint16(&iov, 8, 0);    /* tag length up */
                smb2_set_uint16(&iov, 10, 24);  /* data offset */
                smb2_set_uint16(&iov, 12, SMB2_CREATE_REQUEST_LEASE_SIZE);
                smb2_set_uint32(&iov, 16, htobe32(0x52714c73));
                memcpy(iov.buf + 24, lease_key, SMB2_LEASE_KEY_SIZE);
                smb2_set_uint32(&iov, 40, lease_state);
        }

        pdu = smb2_cmd_create_async(smb2, &req, open_cb, fh);
        if (req.create_context && req.create_context_length) {
                free(req.create_context);
        }
        if (pdu == NULL) {
                smb2_set_error(smb2, "Failed to create create command");
                free_smb2fh(smb2, fh);
                return NULL;
        }

        if (caller_frees_pdu) {
                fh->cancel_pdu = pdu;
                fh->cancel_free_cb = free_cb;
                pdu->free_cb = open_cancelled;
        }
        fh->has_open_tree_id = 1;
        fh->open_tree_id = pdu->header.sync.tree_id;
        pdu->close_if_late = 1;
        pdu->caller_frees_pdu = caller_frees_pdu;
        smb2_queue_pdu(smb2, pdu);
        if (smb2->queue_rejected) {
                /* Same as a failed create: the callback does not run, and
                 * free_cb is only for an explicit cancel of a returned pdu. */
                if (caller_frees_pdu) {
                        pdu->free_cb = NULL;
                        smb2_free_pdu(smb2, pdu);
                }
                free_smb2fh(smb2, fh);
                return NULL;
        }

        return pdu;
}

struct smb2_pdu *
smb2_open_async_pdu(struct smb2_context *smb2, const char *path, int flags,
                    smb2_command_cb cb, void *cb_data, void (*free_cb)(void *))
{
        return _smb2_open_async_with_oplock_or_lease(smb2, path, flags,
                SMB2_OPLOCK_LEVEL_NONE, 0, NULL,
                cb, cb_data, free_cb, 1);
}

int
smb2_open_async_with_oplock_or_lease(struct smb2_context *smb2, const char *path, int flags,
                uint8_t oplock_level, uint32_t lease_state, smb2_lease_key lease_key,
                smb2_command_cb cb, void *cb_data)

{
        struct smb2_pdu *pdu;

        pdu = _smb2_open_async_with_oplock_or_lease(smb2, path, flags,
                oplock_level, lease_state, lease_key,
                cb, cb_data, NULL, 0);
        return pdu ? 0 : -1;
}

int
smb2_open_async(struct smb2_context *smb2, const char *path, int flags,
                smb2_command_cb cb, void *cb_data)
{
        struct smb2_pdu *pdu;

        pdu = _smb2_open_async_with_oplock_or_lease(smb2, path, flags,
                SMB2_OPLOCK_LEVEL_NONE, 0, NULL,
                cb, cb_data, NULL, 0);
        return pdu ? 0 : -1;
}

static void
close_cb(struct smb2_context *smb2, int status,
         void *command_data, void *private_data)
{
        struct smb2fh *fh = private_data;

        if (status == SMB2_STATUS_PENDING) {
                return;
        }
        if (status != SMB2_STATUS_SUCCESS) {
                smb2_set_nterror(smb2, status, "Close failed with (0x%08x) %s",
                               status, nterror_to_str(status));
                fh->cb(smb2, -nterror_to_errno(status), NULL, fh->cb_data);
                free_smb2fh(smb2, fh);
                return;
        }

        fh->cb(smb2, 0, NULL, fh->cb_data);
        free_smb2fh(smb2, fh);
}

int
smb2_close_async(struct smb2_context *smb2, struct smb2fh *fh,
                 smb2_command_cb cb, void *cb_data)
{
        struct smb2_close_request req;
        struct smb2_pdu *pdu;

        if (smb2 == NULL) {
            return -EINVAL;
        }
        if (fh == NULL) {
            smb2_set_error(smb2, "File handle was NULL");
            return -EINVAL;
        }

        fh->cb = cb;
        fh->cb_data = cb_data;

        memset(&req, 0, sizeof(struct smb2_close_request));
        req.flags = SMB2_CLOSE_FLAG_POSTQUERY_ATTRIB;
        memcpy(req.file_id, fh->file_id, SMB2_FD_SIZE);

        pdu = smb2_cmd_close_async(smb2, &req, close_cb, fh);
        smb2_set_tree_id_for_pdu(smb2, pdu, file_handle_tree_id(smb2, fh));
        if (pdu == NULL) {
                smb2_set_error(smb2, "Failed to create close command");
                return -ENOMEM;
        }
        smb2_queue_pdu(smb2, pdu);
        if (smb2->queue_rejected) {
                return -EIO;
        }

        return 0;
}

struct fsync_data {
        smb2_command_cb cb;
        void *cb_data;
};

static void
fsync_cb(struct smb2_context *smb2, int status,
         void *command_data, void *private_data)
{
        struct fsync_data *fsd = private_data;

        if (status != SMB2_STATUS_SUCCESS) {
                smb2_set_nterror(smb2, status, "Flush failed with (0x%08x) %s",
                               status, nterror_to_str(status));
                fsd->cb(smb2, -nterror_to_errno(status), NULL, fsd->cb_data);
                free(fsd);
                return;
        }

        fsd->cb(smb2, 0, NULL, fsd->cb_data);
        free(fsd);
}

int
smb2_fsync_async(struct smb2_context *smb2, struct smb2fh *fh,
                 smb2_command_cb cb, void *cb_data)
{
        struct smb2_flush_request req;
        struct fsync_data *fsd;
        struct smb2_pdu *pdu;

        if (smb2 == NULL) {
            return -EINVAL;
        }
        if (fh == NULL) {
            smb2_set_error(smb2, "File handle was NULL");
            return -EINVAL;
        }

        fsd = calloc(1, sizeof(struct fsync_data));
        if (fsd == NULL) {
                smb2_set_error(smb2, "Failed to allocate fsync_data");
                return -ENOMEM;
        }
        fsd->cb = cb;
        fsd->cb_data = cb_data;

        memset(&req, 0, sizeof(struct smb2_flush_request));
        memcpy(req.file_id, fh->file_id, SMB2_FD_SIZE);

        pdu = smb2_cmd_flush_async(smb2, &req, fsync_cb, fsd);
        smb2_set_tree_id_for_pdu(smb2, pdu, file_handle_tree_id(smb2, fh));
        if (pdu == NULL) {
                smb2_set_error(smb2, "Failed to create flush command");
                free(fsd);
                return -ENOMEM;
        }
        smb2_queue_pdu(smb2, pdu);
        if (smb2->queue_rejected) {
                free(fsd);
                return -EIO;
        }

        return 0;
}

struct read_data {
        smb2_command_cb cb;
        void *cb_data;

        struct smb2_read_cb_data read_cb_data;
};

static void
read_cb(struct smb2_context *smb2, int status,
      void *command_data, void *private_data)
{
        struct read_data *rd = private_data;
        struct smb2_read_reply *rep = command_data;

        if (status && status != SMB2_STATUS_END_OF_FILE) {
                smb2_set_nterror(smb2, status, "Read/Write failed with (0x%08x) %s",
                               status, nterror_to_str(status));
                rd->cb(smb2, -nterror_to_errno(status), &rd->read_cb_data, rd->cb_data);
                free(rd);
                return;
        }

        if (status == SMB2_STATUS_END_OF_FILE) {
                /* The payload is an error reply, not a read reply */
                rd->cb(smb2, 0, &rd->read_cb_data, rd->cb_data);
                free(rd);
                return;
        }

        if (status == SMB2_STATUS_SUCCESS) {
                rd->read_cb_data.fh->offset = rd->read_cb_data.offset + rep->data_length;
        }

        rd->cb(smb2, rep->data_length, &rd->read_cb_data, rd->cb_data);
        free(rd);
}

int
smb2_pread_async(struct smb2_context *smb2, struct smb2fh *fh,
                 uint8_t *buf, uint32_t count, uint64_t offset,
                 smb2_command_cb cb, void *cb_data)
{
        struct smb2_read_request req;
        struct read_data *rd;
        struct smb2_pdu *pdu;
        int needed_credits;

        if (smb2 == NULL) {
                return -EINVAL;
        }
        if (fh == NULL) {
                smb2_set_error(smb2, "File handle was NULL");
                return -EINVAL;
        }

        rd = calloc(1, sizeof(struct read_data));
        if (rd == NULL) {
                smb2_set_error(smb2, "Failed to allocate read_data");
                return -ENOMEM;
        }

        rd->cb = cb;
        rd->cb_data = cb_data;
        rd->read_cb_data.fh = fh;
        rd->read_cb_data.buf = buf;
        rd->read_cb_data.count = count;
        rd->read_cb_data.offset = offset;

        if (count > 0) {
                /* A zero limit means "not negotiated": clamping to it
                 * would wrap the (count - 1) credit computation. */
                if (smb2->max_read_size > 0 && count > smb2->max_read_size) {
                        count = smb2->max_read_size;
                }
                needed_credits = (count - 1) / 65536 + 1;

                if (smb2->dialect > SMB2_VERSION_0202) {
                        if (needed_credits > MAX_CREDITS - 16) {
                                count =  (MAX_CREDITS - 16) * 65536;
                        }
                        needed_credits = (count - 1) / 65536 + 1;
                        /* Queue up to one credit of data until credits arrive. */
                        if (smb2->credits == 0) {
                                if (count > 65536) {
                                        count = 65536;
                                }
                        } else if (needed_credits > smb2->credits) {
                                count = smb2->credits * 65536;
                        }
                } else {
                        if (count > 65536) {
                                count = 65536;
                        }
                }
                needed_credits = (count - 1) / 65536 + 1;
        }

        memset(&req, 0, sizeof(struct smb2_read_request));
        req.flags = 0;
        req.length = count;
        req.offset = offset;
        req.buf = buf;
        memcpy(req.file_id, fh->file_id, SMB2_FD_SIZE);
        req.minimum_count = 0;
        req.channel = SMB2_CHANNEL_NONE;
        req.remaining_bytes = 0;

        pdu = smb2_cmd_read_async(smb2, &req, read_cb, rd);
        smb2_set_tree_id_for_pdu(smb2, pdu, file_handle_tree_id(smb2, fh));
        if (pdu == NULL) {
                smb2_set_error(smb2, "Failed to create read command");
                free(rd);
                return -EINVAL;
        }

        smb2_queue_pdu(smb2, pdu);
        if (smb2->queue_rejected) {
                free(rd);
                return -EIO;
        }

        return 0;
}

int
smb2_read_async(struct smb2_context *smb2, struct smb2fh *fh,
                uint8_t *buf, uint32_t count,
                smb2_command_cb cb, void *cb_data)
{
        if (smb2 == NULL) {
                return -EINVAL;
        }
        if (fh == NULL) {
                smb2_set_error(smb2, "File handle was NULL");
                return -EINVAL;
        }

        return smb2_pread_async(smb2, fh, buf, count, fh->offset,
                                cb, cb_data);
}

struct write_data {
        smb2_command_cb cb;
        void *cb_data;

        struct smb2_write_cb_data write_cb_data;
        /* Bytes queued. write_cb_data.count stays the caller's length. */
        uint32_t sent;
};

static void
write_cb(struct smb2_context *smb2, int status,
      void *command_data, void *private_data)
{
        struct write_data *wd = private_data;
        struct smb2_write_reply *rep = command_data;

        if (status && status != SMB2_STATUS_END_OF_FILE) {
                smb2_set_nterror(smb2, status, "Read/Write failed with (0x%08x) %s",
                               status, nterror_to_str(status));
                wd->cb(smb2, -nterror_to_errno(status), &wd->write_cb_data, wd->cb_data);
                free(wd);
                return;
        }

        if (status == SMB2_STATUS_END_OF_FILE) {
                /* The payload is an error reply, not a write reply */
                wd->cb(smb2, 0, &wd->write_cb_data, wd->cb_data);
                free(wd);
                return;
        }

        /*
         * rep->count advances the file offset. A reply above the bytes
         * queued skips the tail of a sequential write.
         */
        if (rep != NULL && rep->count > wd->sent) {
                smb2_set_error(smb2, "Write reply counted %u bytes, "
                               "%u were sent", rep->count,
                               wd->sent);
                wd->cb(smb2, -EIO, &wd->write_cb_data, wd->cb_data);
                free(wd);
                return;
        }

        if (status == SMB2_STATUS_SUCCESS) {
                wd->write_cb_data.fh->offset = wd->write_cb_data.offset + rep->count;
        }

        wd->cb(smb2, rep->count, &wd->write_cb_data, wd->cb_data);
        free(wd);
}

int
smb2_pwrite_async(struct smb2_context *smb2, struct smb2fh *fh,
                  const uint8_t *buf, uint32_t count, uint64_t offset,
                  smb2_command_cb cb, void *cb_data)
{
        struct smb2_write_request req;
        struct write_data *wr;
        struct smb2_pdu *pdu;
        int needed_credits;

        if (smb2 == NULL) {
                return -EINVAL;
        }
        if (fh == NULL) {
                smb2_set_error(smb2, "File handle was NULL");
                return -EINVAL;
        }

        wr = calloc(1, sizeof(struct write_data));
        if (wr == NULL) {
                smb2_set_error(smb2, "Failed to allocate write_data");
                return -ENOMEM;
        }

        wr->cb = cb;
        wr->cb_data = cb_data;
        wr->write_cb_data.fh = fh;
        wr->write_cb_data.buf = buf;
        wr->write_cb_data.count = count;
        wr->write_cb_data.offset = offset;

        if (count > 0) {
                if (smb2->max_write_size > 0 && count > smb2->max_write_size) {
                        count = smb2->max_write_size;
                }
                needed_credits = (count - 1) / 65536 + 1;

                if (smb2->dialect > SMB2_VERSION_0202) {
                        if (needed_credits > MAX_CREDITS - 16) {
                                count =  (MAX_CREDITS - 16) * 65536;
                        }
                        needed_credits = (count - 1) / 65536 + 1;
                        if (smb2->credits == 0) {
                                if (count > 65536) {
                                        count = 65536;
                                }
                        } else if (needed_credits > smb2->credits) {
                                count = smb2->credits * 65536;
                        }
                } else {
                        if (count > 65536) {
                                count = 65536;
                        }
                }
                /*
                 * smb2_encode_write_request() clamps !multi_credit
                 * requests to 64 KiB; match it here so the reply
                 * ceiling equals the on-wire amount.
                 */
                if (!smb2->supports_multi_credit && count > 65536) {
                        count = 65536;
                }
                needed_credits = (count - 1) / 65536 + 1;
        }

        wr->sent = count;

        memset(&req, 0, sizeof(struct smb2_write_request));
        req.length = count;
        req.offset = offset;
        req.buf = buf;
        memcpy(req.file_id, fh->file_id, SMB2_FD_SIZE);
        req.channel = SMB2_CHANNEL_NONE;
        req.remaining_bytes = 0;
        req.flags = 0;

        pdu = smb2_cmd_write_async(smb2, &req, 0, write_cb, wr);
        smb2_set_tree_id_for_pdu(smb2, pdu, file_handle_tree_id(smb2, fh));
        if (pdu == NULL) {
                smb2_set_error(smb2, "Failed to create write command");
                free(wr);
                return -EINVAL;
        }
        smb2_queue_pdu(smb2, pdu);
        if (smb2->queue_rejected) {
                free(wr);
                return -EIO;
        }

        return 0;
}

int
smb2_write_async(struct smb2_context *smb2, struct smb2fh *fh,
                 const uint8_t *buf, uint32_t count,
                 smb2_command_cb cb, void *cb_data)
{
        if (smb2 == NULL) {
                return -EINVAL;
        }
        if (fh == NULL) {
                smb2_set_error(smb2, "File handle was NULL");
                return -EINVAL;
        }
        return smb2_pwrite_async(smb2, fh, buf, count, fh->offset,
                                 cb, cb_data);
}

int64_t
smb2_lseek(struct smb2_context *smb2, struct smb2fh *fh,
           int64_t offset, int whence, uint64_t *current_offset)
{
        int64_t base;

        if (smb2 == NULL) {
                return -EINVAL;
        }
        if (fh == NULL) {
                smb2_set_error(smb2, "File handle was NULL");
                return -EINVAL;
        }
        switch (whence) {
        case SEEK_SET:
                base = 0;
                break;
        case SEEK_CUR:
                base = fh->offset;
                break;
        case SEEK_END:
                base = fh->end_of_file;
                break;
        default:
                smb2_set_error(smb2, "Invalid whence(%d) for lseek", whence);
                return -EINVAL;
        }
        if (base < 0 || offset < -base || (offset > 0 && base > INT64_MAX - offset)) {
                smb2_set_error(smb2, "Lseek offset is outside the supported range");
                return -EINVAL;
        }
        fh->offset = base + offset;
        if (current_offset) {
                *current_offset = fh->offset;
        }
        return fh->offset;
}

struct create_cb_data {
        smb2_command_cb cb;
        void *cb_data;
        uint32_t status;
        /*
         * Number of compound PDUs that still hold a pointer to this
         * structure. Every callback drops one reference on every exit
         * path; the drop that reaches zero completes the command, so the
         * user callback runs and the structure is freed exactly once no
         * matter in which order the library fires the members (reply
         * order, PDU timeout or context teardown).
         */
        int pending;
};

static void
create_complete(struct smb2_context *smb2, struct create_cb_data *create_data)
{
        int status = 0;

        if (create_data->status != SMB2_STATUS_SUCCESS) {
                status = -nterror_to_errno(create_data->status);
        }

        create_data->cb(smb2, status, NULL, create_data->cb_data);
        free(create_data);
}

static void
create_unref(struct smb2_context *smb2, struct create_cb_data *create_data)
{
        if (--create_data->pending == 0) {
                create_complete(smb2, create_data);
        }
}

static void
create_cb_2(struct smb2_context *smb2, int status,
            void *command_data, void *private_data)
{
        struct create_cb_data *create_data = private_data;

        if (create_data->status == SMB2_STATUS_SUCCESS &&
            status != SMB2_STATUS_SUCCESS) {
                smb2_set_nterror(smb2, status, "%s", nterror_to_str(status));
                create_data->status = status;
        }
        create_unref(smb2, create_data);
}

static void
create_cb_1(struct smb2_context *smb2, int status,
            void *command_data, void *private_data)
{
        struct create_cb_data *create_data = private_data;

        if (status != SMB2_STATUS_SUCCESS) {
                smb2_set_nterror(smb2, status, "Create failed with status %s.",
                                 nterror_to_str(status));
        }
        if (create_data->status == SMB2_STATUS_SUCCESS) {
                create_data->status = status;
        }
        create_unref(smb2, create_data);
}

static int
smb2_unlink_internal(struct smb2_context *smb2, const char *path,
                     int is_dir,
                     smb2_command_cb cb, void *cb_data)
{
        struct create_cb_data *create_data;
        struct smb2_create_request cr_req;
        struct smb2_set_info_request si_req;
        struct smb2_file_disposition_info fdi;
        struct smb2_close_request cl_req;
        struct smb2_pdu *pdu, *next_pdu;

        if (smb2 == NULL) {
                return -EINVAL;
        }

        create_data = calloc(1, sizeof(struct create_cb_data));
        if (create_data == NULL) {
                smb2_set_error(smb2, "Failed to allocate create_data");
                return -ENOMEM;
        }

        create_data->cb = cb;
        create_data->cb_data = cb_data;


        memset(&cr_req, 0, sizeof(struct smb2_create_request));
        cr_req.requested_oplock_level = SMB2_OPLOCK_LEVEL_NONE;
        cr_req.impersonation_level = SMB2_IMPERSONATION_IMPERSONATION;
        cr_req.desired_access = SMB2_DELETE;
        if (is_dir) {
                cr_req.file_attributes = SMB2_FILE_ATTRIBUTE_DIRECTORY;
        } else {
                cr_req.file_attributes = SMB2_FILE_ATTRIBUTE_NORMAL;
        }
        cr_req.share_access = SMB2_FILE_SHARE_READ | SMB2_FILE_SHARE_WRITE |
                SMB2_FILE_SHARE_DELETE;
        cr_req.create_disposition = SMB2_FILE_OPEN;
        /*
         * Open the reparse point itself rather than following it, so that
         * unlink() removes a symlink instead of what it points at, the
         * way posix unlink() does. This is ignored for files that are not
         * reparse points.
         */
        cr_req.create_options = SMB2_FILE_OPEN_REPARSE_POINT;
        if (is_dir) {
                cr_req.create_options |= SMB2_FILE_DIRECTORY_FILE;
        } else {
                cr_req.create_options |= SMB2_FILE_NON_DIRECTORY_FILE |
                        SMB2_FILE_DELETE_ON_CLOSE;
        }
        cr_req.name = path;

        pdu = smb2_cmd_create_async(smb2, &cr_req, create_cb_1, create_data);
        if (pdu == NULL) {
                smb2_set_error(smb2, "Failed to create create command");
                free(create_data);
                return -ENOMEM;
        }
        create_data->pending = 1;

        if (is_dir) {
                /*
                 * FILE_DELETE_ON_CLOSE silently leaves a directory that is
                 * not empty; setting the disposition fails for it.
                 */
                fdi.delete_pending = 1;

                memset(&si_req, 0, sizeof(struct smb2_set_info_request));
                si_req.info_type = SMB2_0_INFO_FILE;
                si_req.file_info_class = SMB2_FILE_DISPOSITION_INFORMATION;
                memcpy(si_req.file_id, compound_file_id, SMB2_FD_SIZE);
                si_req.input_data = &fdi;
                si_req.buffer_length = sizeof(fdi);

                next_pdu = smb2_cmd_set_info_async(smb2, &si_req, create_cb_2,
                                                   create_data);
                if (next_pdu == NULL) {
                        smb2_set_error(smb2, "Failed to create set-info command");
                        smb2_free_pdu(smb2, pdu);
                        free(create_data);
                        return -ENOMEM;
                }
                smb2_add_compound_pdu(smb2, pdu, next_pdu);
                create_data->pending++;
        }

        memset(&cl_req, 0, sizeof(struct smb2_close_request));
        cl_req.flags = SMB2_CLOSE_FLAG_POSTQUERY_ATTRIB;
        memcpy(cl_req.file_id, compound_file_id, SMB2_FD_SIZE);

        next_pdu = smb2_cmd_close_async(smb2, &cl_req, create_cb_2, create_data);
        if (next_pdu == NULL) {
                smb2_set_error(smb2, "Failed to create close command");
                smb2_free_pdu(smb2, pdu);
                free(create_data);
                return -ENOMEM;
        }
        smb2_add_compound_pdu(smb2, pdu, next_pdu);
        create_data->pending++;

        smb2_queue_pdu(smb2, pdu);
        if (smb2->queue_rejected) {
                free(create_data);
                return -EIO;
        }

        return 0;
}

int
smb2_unlink_async(struct smb2_context *smb2, const char *path,
                  smb2_command_cb cb, void *cb_data)
{
        return smb2_unlink_internal(smb2, path, 0, cb, cb_data);
}

int
smb2_rmdir_async(struct smb2_context *smb2, const char *path,
                 smb2_command_cb cb, void *cb_data)
{
        return smb2_unlink_internal(smb2, path, 1, cb, cb_data);
}

int
smb2_mkdir_async(struct smb2_context *smb2, const char *path,
                 smb2_command_cb cb, void *cb_data)
{
        struct create_cb_data *create_data;
        struct smb2_create_request cr_req;
        struct smb2_close_request cl_req;
        struct smb2_pdu *pdu, *next_pdu;

        if (smb2 == NULL) {
                return -EINVAL;
        }

        create_data = calloc(1, sizeof(struct create_cb_data));
        if (create_data == NULL) {
                smb2_set_error(smb2, "Failed to allocate create_data");
                return -ENOMEM;
        }

        create_data->cb = cb;
        create_data->cb_data = cb_data;

        memset(&cr_req, 0, sizeof(struct smb2_create_request));
        cr_req.requested_oplock_level = SMB2_OPLOCK_LEVEL_NONE;
        cr_req.impersonation_level = SMB2_IMPERSONATION_IMPERSONATION;
        cr_req.desired_access = SMB2_FILE_READ_ATTRIBUTES;
        cr_req.file_attributes = SMB2_FILE_ATTRIBUTE_DIRECTORY;
        cr_req.share_access = SMB2_FILE_SHARE_READ | SMB2_FILE_SHARE_WRITE;
        cr_req.create_disposition = SMB2_FILE_CREATE;
        cr_req.create_options = SMB2_FILE_DIRECTORY_FILE;
        cr_req.name = path;

        pdu = smb2_cmd_create_async(smb2, &cr_req, create_cb_1, create_data);
        if (pdu == NULL) {
                smb2_set_error(smb2, "Failed to create create command");
                free(create_data);
                return -ENOMEM;
        }

        memset(&cl_req, 0, sizeof(struct smb2_close_request));
        cl_req.flags = SMB2_CLOSE_FLAG_POSTQUERY_ATTRIB;
        memcpy(cl_req.file_id, compound_file_id, SMB2_FD_SIZE);

        next_pdu = smb2_cmd_close_async(smb2, &cl_req, create_cb_2, create_data);
        if (next_pdu == NULL) {
                smb2_set_error(smb2, "Failed to create close command");
                smb2_free_pdu(smb2, pdu);
                free(create_data);
                return -ENOMEM;
        }
        smb2_add_compound_pdu(smb2, pdu, next_pdu);

        create_data->pending = 2;
        smb2_queue_pdu(smb2, pdu);
        if (smb2->queue_rejected) {
                free(create_data);
                return -EIO;
        }

        return 0;
}

struct stat_cb_data {
        smb2_command_cb cb;
        void *cb_data;

        uint32_t status;
        uint8_t info_type;
        uint8_t file_info_class;
        void *st;
        /*
         * FILE_ALL_INFORMATION does not carry the reparse tag so we ask
         * for FILE_ATTRIBUTE_TAG_INFORMATION as well and stash the tag
         * here until we build the stat structure.
         */
        uint32_t reparse_tag;
        /* Compound PDU references; see stat_cb_data. */
        int pending;
};

static void
stat_complete(struct smb2_context *smb2, struct stat_cb_data *stat_data)
{
        /*
         * The attribute-tag query can complete after the info query: the
         * fstat compound is unrelated, so the server may reorder the
         * replies. Apply the final tag before reporting — reclassifying
         * here is idempotent when the tag was already known at decode
         * time.
         */
        if (stat_data->status == SMB2_STATUS_SUCCESS &&
            stat_data->info_type == SMB2_0_INFO_FILE &&
            stat_data->file_info_class == SMB2_FILE_ALL_INFORMATION) {
                struct smb2_stat_64 *st = stat_data->st;

                smb2_set_stat_type(st, st->smb2_attributes,
                                   stat_data->reparse_tag);
        }
        if (stat_data->status != SMB2_STATUS_SUCCESS) {
                smb2_set_nterror(smb2, stat_data->status, "Query info failed with "
                                 "(0x%08x) %s", stat_data->status,
                                 nterror_to_str(stat_data->status));
        }

        stat_data->cb(smb2, -nterror_to_errno(stat_data->status),
                      stat_data->st, stat_data->cb_data);
        free(stat_data);
}

static void
stat_unref(struct smb2_context *smb2, struct stat_cb_data *stat_data)
{
        if (--stat_data->pending == 0) {
                stat_complete(smb2, stat_data);
        }
}

/*
 * FILE_ALL_INFORMATION does not contain the reparse tag, so stat and
 * fstat also ask for FILE_ATTRIBUTE_TAG_INFORMATION and remember the tag
 * here. This query is compounded ahead of the FILE_ALL_INFORMATION one
 * so that the tag is already known when we build the stat structure.
 */
static void
stat_attribute_tag_cb(struct smb2_context *smb2, int status,
                      void *command_data, void *private_data)
{
        struct stat_cb_data *stat_data = private_data;
        struct smb2_query_info_reply *rep = command_data;
        struct smb2_file_attribute_tag_info *tag;

        /*
         * Deliberately do not fail the stat if this query failed. Not
         * every server knows this info class and all we lose is the tag,
         * in which case we just report the reparse point as a link the
         * way we always used to.
         */
        if (status == SMB2_STATUS_SUCCESS && rep != NULL) {
                tag = rep->output_buffer;
                if (tag) {
                        stat_data->reparse_tag = tag->reparse_tag;
                        smb2_free_data(smb2, tag);
                }
        } else if (smb2_reply_has_output(status, rep)) {
                smb2_free_data(smb2, rep->output_buffer);
        }
        stat_unref(smb2, stat_data);
}

static void
fstat_cb_1(struct smb2_context *smb2, int status,
           void *command_data, void *private_data)
{
        struct stat_cb_data *stat_data = private_data;
        struct smb2_query_info_reply *rep = command_data;
        struct smb2_file_all_info *fs;
        struct smb2_stat_64 *st = stat_data->st;

        if (stat_data->status == SMB2_STATUS_SUCCESS) {
                stat_data->status = status;
        }
        if (stat_data->status != SMB2_STATUS_SUCCESS) {
                smb2_set_nterror(smb2, stat_data->status, "Query info failed with "
                                 "(0x%08x) %s", stat_data->status,
                                 nterror_to_str(stat_data->status));
                if (smb2_reply_has_output(status, rep)) {
                        smb2_free_data(smb2, rep->output_buffer);
                }
                stat_unref(smb2, stat_data);
                return;
        }
        fs = rep->output_buffer;
        /* A server can claim success and still send no output buffer */
        if (fs == NULL) {
                smb2_set_error(smb2, "Query info reply has no data");
                stat_data->status = SMB2_STATUS_DATA_ERROR;
                stat_unref(smb2, stat_data);
                return;
        }

        smb2_set_stat_type(st, fs->basic.file_attributes,
                           stat_data->reparse_tag);
        st->smb2_nlink      = fs->standard.number_of_links;
        st->smb2_ino        = fs->index_number;
        st->smb2_size       = fs->standard.end_of_file;
        st->smb2_atime      = fs->basic.last_access_time.tv_sec;
        st->smb2_atime_nsec = fs->basic.last_access_time.tv_usec *
                1000;
        st->smb2_mtime      = fs->basic.last_write_time.tv_sec;
        st->smb2_mtime_nsec = fs->basic.last_write_time.tv_usec *
                1000;
        st->smb2_ctime      = fs->basic.change_time.tv_sec;
        st->smb2_ctime_nsec = fs->basic.change_time.tv_usec *
                1000;
        st->smb2_btime      = fs->basic.creation_time.tv_sec;
        st->smb2_btime_nsec = fs->basic.creation_time.tv_usec *
                1000;

        smb2_free_data(smb2, fs);

        stat_unref(smb2, stat_data);
}

int
smb2_fstat_async(struct smb2_context *smb2, struct smb2fh *fh,
                 struct smb2_stat_64 *st,
                 smb2_command_cb cb, void *cb_data)
{
        struct stat_cb_data *stat_data;
        struct smb2_query_info_request req;
        struct smb2_pdu *pdu, *next_pdu;

        if (smb2 == NULL) {
                return -EINVAL;
        }
        if (fh == NULL) {
                smb2_set_error(smb2, "File handle was NULL");
                return -EINVAL;
        }

        stat_data = calloc(1, sizeof(struct stat_cb_data));
        if (stat_data == NULL) {
                smb2_set_error(smb2, "Failed to allocate stat_data");
                return -ENOMEM;
        }

        stat_data->cb = cb;
        stat_data->cb_data = cb_data;
        stat_data->st = st;
        stat_data->info_type = SMB2_0_INFO_FILE;
        stat_data->file_info_class = SMB2_FILE_ALL_INFORMATION;

        memset(&req, 0, sizeof(struct smb2_query_info_request));
        req.info_type = SMB2_0_INFO_FILE;
        req.file_info_class = SMB2_FILE_ATTRIBUTE_TAG_INFORMATION;
        req.output_buffer_length = DEFAULT_OUTPUT_BUFFER_LENGTH;
        req.additional_information = 0;
        req.flags = 0;
        memcpy(req.file_id, fh->file_id, SMB2_FD_SIZE);

        pdu = smb2_cmd_query_info_async(smb2, &req, stat_attribute_tag_cb,
                                        stat_data);
        if (pdu == NULL) {
                smb2_set_error(smb2, "Failed to create query command");
                free(stat_data);
                return -ENOMEM;
        }

        /*
         * Unrelated, with the real FileId: there is no CREATE in this
         * chain and ksmbd only resolves the related-operation FileId
         * from a CREATE, failing this with STATUS_FILE_CLOSED. It also
         * keeps a failed attribute tag query from failing this one.
         */
        req.file_info_class = SMB2_FILE_ALL_INFORMATION;

        next_pdu = smb2_cmd_query_info_async(smb2, &req, fstat_cb_1, stat_data);
        if (next_pdu == NULL) {
                smb2_set_error(smb2, "Failed to create query command");
                free(stat_data);
                smb2_free_pdu(smb2, pdu);
                return -ENOMEM;
        }
        smb2_set_tree_id_for_pdu(smb2, pdu, file_handle_tree_id(smb2, fh));
        smb2_set_tree_id_for_pdu(smb2, next_pdu, file_handle_tree_id(smb2, fh));
        smb2_add_unrelated_compound_pdu(smb2, pdu, next_pdu);

        /* attribute tag query + info query */
        stat_data->pending = 2;
        smb2_queue_pdu(smb2, pdu);
        if (smb2->queue_rejected) {
                free(stat_data);
                return -EIO;
        }

        return 0;
}

static void
getinfo_cb_3(struct smb2_context *smb2, int status,
             void *command_data _U_, void *private_data)
{
        struct stat_cb_data *stat_data = private_data;

        if (stat_data->status == SMB2_STATUS_SUCCESS) {
                stat_data->status = status;
        }
        stat_unref(smb2, stat_data);
}

static void
getinfo_cb_2(struct smb2_context *smb2, int status,
             void *command_data, void *private_data)
{
        struct stat_cb_data *stat_data = private_data;
        struct smb2_query_info_reply *rep = command_data;

        if (stat_data->status == SMB2_STATUS_SUCCESS) {
                stat_data->status = status;
        }
        if (stat_data->status != SMB2_STATUS_SUCCESS) {
                if (smb2_reply_has_output(status, rep)) {
                        smb2_free_data(smb2, rep->output_buffer);
                }
                stat_unref(smb2, stat_data);
                return;
        }
        /* A server can claim success and still send no output buffer */
        if (rep->output_buffer == NULL) {
                stat_data->status = SMB2_STATUS_DATA_ERROR;
                stat_unref(smb2, stat_data);
                return;
        }

        if (stat_data->info_type == SMB2_0_INFO_FILE &&
            stat_data->file_info_class == SMB2_FILE_ALL_INFORMATION) {
                struct smb2_stat_64 *st = stat_data->st;
                struct smb2_file_all_info *fs = rep->output_buffer;

                smb2_set_stat_type(st, fs->basic.file_attributes,
                                   stat_data->reparse_tag);
                st->smb2_nlink      = fs->standard.number_of_links;
                st->smb2_ino        = fs->index_number;
                st->smb2_size       = fs->standard.end_of_file;
                st->smb2_atime      = fs->basic.last_access_time.tv_sec;
                st->smb2_atime_nsec = fs->basic.last_access_time.tv_usec *
                        1000;
                st->smb2_mtime      = fs->basic.last_write_time.tv_sec;
                st->smb2_mtime_nsec = fs->basic.last_write_time.tv_usec *
                        1000;
                st->smb2_ctime      = fs->basic.change_time.tv_sec;
                st->smb2_ctime_nsec = fs->basic.change_time.tv_usec *
                        1000;
                st->smb2_btime      = fs->basic.creation_time.tv_sec;
                st->smb2_btime_nsec = fs->basic.creation_time.tv_usec *
                        1000;
        } else if (stat_data->info_type == SMB2_0_INFO_FILESYSTEM &&
                   stat_data->file_info_class == SMB2_FILE_FS_FULL_SIZE_INFORMATION) {
                struct smb2_statvfs *statvfs = stat_data->st;
                struct smb2_file_fs_full_size_info *vfs = rep->output_buffer;

                memset(statvfs, 0, sizeof(struct smb2_statvfs));
                statvfs->f_bsize = statvfs->f_frsize =
                        vfs->bytes_per_sector *
                        vfs->sectors_per_allocation_unit;
                statvfs->f_blocks = vfs->total_allocation_units;
                statvfs->f_bfree = statvfs->f_bavail =
                        vfs->caller_available_allocation_units;
        }
        smb2_free_data(smb2, rep->output_buffer);
        stat_unref(smb2, stat_data);
}

static void
getinfo_cb_1(struct smb2_context *smb2, int status,
             void *command_data _U_, void *private_data)
{
        struct stat_cb_data *stat_data = private_data;

        if (stat_data->status == SMB2_STATUS_SUCCESS) {
                stat_data->status = status;
        }
        stat_unref(smb2, stat_data);
}

static int
smb2_getinfo_async(struct smb2_context *smb2, const char *path,
                   uint8_t info_type, uint8_t file_info_class,
                   void *st,
                   smb2_command_cb cb, void *cb_data)
{
        struct stat_cb_data *stat_data;
        struct smb2_create_request cr_req;
        struct smb2_query_info_request qi_req;
        struct smb2_close_request cl_req;
        struct smb2_pdu *pdu, *next_pdu;

        if (smb2 == NULL) {
                return -EINVAL;
        }

        stat_data = calloc(1, sizeof(struct stat_cb_data));
        if (stat_data == NULL) {
                smb2_set_error(smb2, "Failed to allocate create_data");
                return -1;
        }

        stat_data->cb = cb;
        stat_data->cb_data = cb_data;
        stat_data->info_type = info_type;
        stat_data->file_info_class = file_info_class;
        stat_data->st = st;

        /* CREATE command */
        memset(&cr_req, 0, sizeof(struct smb2_create_request));
        cr_req.requested_oplock_level = SMB2_OPLOCK_LEVEL_NONE;
        cr_req.impersonation_level = SMB2_IMPERSONATION_IMPERSONATION;
        cr_req.desired_access = SMB2_FILE_READ_ATTRIBUTES | SMB2_FILE_READ_EA;
        cr_req.file_attributes = 0;
        cr_req.share_access = SMB2_FILE_SHARE_READ | SMB2_FILE_SHARE_WRITE;
        cr_req.create_disposition = SMB2_FILE_OPEN;
        cr_req.create_options = 0;
        cr_req.name = path;

        pdu = smb2_cmd_create_async(smb2, &cr_req, getinfo_cb_1, stat_data);
        if (pdu == NULL) {
                smb2_set_error(smb2, "Failed to create create command");
                free(stat_data);
                return -1;
        }

        /* QUERY INFO command for the reparse tag, only needed for stat() */
        if (info_type == SMB2_0_INFO_FILE &&
            file_info_class == SMB2_FILE_ALL_INFORMATION) {
                memset(&qi_req, 0, sizeof(struct smb2_query_info_request));
                qi_req.info_type = SMB2_0_INFO_FILE;
                qi_req.file_info_class = SMB2_FILE_ATTRIBUTE_TAG_INFORMATION;
                qi_req.output_buffer_length = DEFAULT_OUTPUT_BUFFER_LENGTH;
                qi_req.additional_information = 0;
                qi_req.flags = 0;
                memcpy(qi_req.file_id, compound_file_id, SMB2_FD_SIZE);

                next_pdu = smb2_cmd_query_info_async(smb2, &qi_req,
                                                     stat_attribute_tag_cb,
                                                     stat_data);
                if (next_pdu == NULL) {
                        smb2_set_error(smb2, "Failed to create query command");
                        free(stat_data);
                        smb2_free_pdu(smb2, pdu);
                        return -1;
                }
                smb2_add_compound_pdu(smb2, pdu, next_pdu);
        }

        /* QUERY INFO command */
        memset(&qi_req, 0, sizeof(struct smb2_query_info_request));
        qi_req.info_type = info_type;
        qi_req.file_info_class = file_info_class;
        qi_req.output_buffer_length = DEFAULT_OUTPUT_BUFFER_LENGTH;
        qi_req.additional_information = 0;
        qi_req.flags = 0;
        memcpy(qi_req.file_id, compound_file_id, SMB2_FD_SIZE);

        next_pdu = smb2_cmd_query_info_async(smb2, &qi_req,
                                             getinfo_cb_2, stat_data);
        if (next_pdu == NULL) {
                smb2_set_error(smb2, "Failed to create query command");
                free(stat_data);
                smb2_free_pdu(smb2, pdu);
                return -1;
        }
        smb2_add_compound_pdu(smb2, pdu, next_pdu);

        /* CLOSE command */
        memset(&cl_req, 0, sizeof(struct smb2_close_request));
        cl_req.flags = SMB2_CLOSE_FLAG_POSTQUERY_ATTRIB;
        memcpy(cl_req.file_id, compound_file_id, SMB2_FD_SIZE);

        next_pdu = smb2_cmd_close_async(smb2, &cl_req, getinfo_cb_3, stat_data);
        if (next_pdu == NULL) {
                free(stat_data);
                smb2_free_pdu(smb2, pdu);
                return -1;
        }
        smb2_add_compound_pdu(smb2, pdu, next_pdu);

        /* create + [attribute tag query] + info query + close */
        stat_data->pending =
                (info_type == SMB2_0_INFO_FILE &&
                 file_info_class == SMB2_FILE_ALL_INFORMATION) ? 4 : 3;
        smb2_queue_pdu(smb2, pdu);
        if (smb2->queue_rejected) {
                free(stat_data);
                return -EIO;
        }

        return 0;
}

int
smb2_stat_async(struct smb2_context *smb2, const char *path,
                struct smb2_stat_64 *st,
                smb2_command_cb cb, void *cb_data)
{
        return smb2_getinfo_async(smb2, path,
                                  SMB2_0_INFO_FILE,
                                  SMB2_FILE_ALL_INFORMATION,
                                  st, cb, cb_data);
}

int
smb2_statvfs_async(struct smb2_context *smb2, const char *path,
                   struct smb2_statvfs *statvfs,
                   smb2_command_cb cb, void *cb_data)
{
        return smb2_getinfo_async(smb2, path,
                                  SMB2_0_INFO_FILESYSTEM,
                                  SMB2_FILE_FS_FULL_SIZE_INFORMATION,
                                  statvfs, cb, cb_data);
}

struct trunc_cb_data {
        smb2_command_cb cb;
        void *cb_data;

        uint32_t status;
        uint64_t length;
        /*
         * Number of compound PDUs that still hold a pointer to this
         * structure; see create_cb_data.pending for the discipline.
         */
        int pending;
};

static void
trunc_complete(struct smb2_context *smb2, struct trunc_cb_data *trunc_data)
{
        if (trunc_data->status != SMB2_STATUS_SUCCESS) {
                smb2_set_nterror(smb2, trunc_data->status, "Truncate failed with "
                                 "(0x%08x) %s", trunc_data->status,
                                 nterror_to_str(trunc_data->status));
        }

        trunc_data->cb(smb2, -nterror_to_errno(trunc_data->status),
                       NULL, trunc_data->cb_data);
        free(trunc_data);
}

static void
trunc_unref(struct smb2_context *smb2, struct trunc_cb_data *trunc_data)
{
        if (--trunc_data->pending == 0) {
                trunc_complete(smb2, trunc_data);
        }
}

static void
trunc_cb_3(struct smb2_context *smb2, int status,
           void *command_data _U_, void *private_data)
{
        struct trunc_cb_data *trunc_data = private_data;

        if (trunc_data->status == SMB2_STATUS_SUCCESS) {
                trunc_data->status = status;
        }
        trunc_unref(smb2, trunc_data);
}

static void
trunc_cb_2(struct smb2_context *smb2, int status,
           void *command_data, void *private_data)
{
        struct trunc_cb_data *trunc_data = private_data;

        if (trunc_data->status == SMB2_STATUS_SUCCESS) {
                trunc_data->status = status;
        }
        trunc_unref(smb2, trunc_data);
}

static void
trunc_cb_1(struct smb2_context *smb2, int status,
           void *command_data _U_, void *private_data)
{
        struct trunc_cb_data *trunc_data = private_data;

        if (trunc_data->status == SMB2_STATUS_SUCCESS) {
                trunc_data->status = status;
        }
        trunc_unref(smb2, trunc_data);
}

int
smb2_truncate_async(struct smb2_context *smb2, const char *path,
                    uint64_t length, smb2_command_cb cb, void *cb_data)
{
        struct trunc_cb_data *trunc_data;
        struct smb2_create_request cr_req;
        struct smb2_set_info_request si_req;
        struct smb2_close_request cl_req;
        struct smb2_pdu *pdu, *next_pdu;
        struct smb2_file_end_of_file_info eofi _U_;

        if (smb2 == NULL) {
                return -EINVAL;
        }

        trunc_data = calloc(1, sizeof(struct trunc_cb_data));
        if (trunc_data == NULL) {
                smb2_set_error(smb2, "Failed to allocate trunc_data");
                return -ENOMEM;
        }

        trunc_data->cb = cb;
        trunc_data->cb_data = cb_data;
        trunc_data->length = length;

        /* CREATE command */
        memset(&cr_req, 0, sizeof(struct smb2_create_request));
        cr_req.requested_oplock_level = SMB2_OPLOCK_LEVEL_NONE;
        cr_req.impersonation_level = SMB2_IMPERSONATION_IMPERSONATION;
        cr_req.desired_access = SMB2_GENERIC_WRITE;
        cr_req.file_attributes = 0;
        cr_req.share_access = SMB2_FILE_SHARE_READ | SMB2_FILE_SHARE_WRITE;
        cr_req.create_disposition = SMB2_FILE_OPEN;
        cr_req.create_options = SMB2_FILE_NON_DIRECTORY_FILE;
        cr_req.name = path;

        pdu = smb2_cmd_create_async(smb2, &cr_req, trunc_cb_1, trunc_data);
        if (pdu == NULL) {
                smb2_set_error(smb2, "Failed to create create command");
                free(trunc_data);
                return -EINVAL;
        }

        /* SET INFO command */
        eofi.end_of_file = length;

        memset(&si_req, 0, sizeof(struct smb2_set_info_request));
        si_req.info_type = SMB2_0_INFO_FILE;
        si_req.file_info_class = SMB2_FILE_END_OF_FILE_INFORMATION;
        si_req.additional_information = 0;
        memcpy(si_req.file_id, compound_file_id, SMB2_FD_SIZE);
        si_req.input_data = &eofi;

        next_pdu = smb2_cmd_set_info_async(smb2, &si_req,
                                           trunc_cb_2, trunc_data);
        if (next_pdu == NULL) {
                smb2_set_error(smb2, "Failed to create set command. %s",
                               smb2_get_error(smb2));
                free(trunc_data);
                smb2_free_pdu(smb2, pdu);
                return -EINVAL;
        }
        smb2_add_compound_pdu(smb2, pdu, next_pdu);

        /* CLOSE command */
        memset(&cl_req, 0, sizeof(struct smb2_close_request));
        cl_req.flags = SMB2_CLOSE_FLAG_POSTQUERY_ATTRIB;
        memcpy(cl_req.file_id, compound_file_id, SMB2_FD_SIZE);

        next_pdu = smb2_cmd_close_async(smb2, &cl_req, trunc_cb_3, trunc_data);
        if (next_pdu == NULL) {
                free(trunc_data);
                smb2_free_pdu(smb2, pdu);
                return -EINVAL;
        }
        smb2_add_compound_pdu(smb2, pdu, next_pdu);

        /* create + set info + close */
        trunc_data->pending = 3;
        smb2_queue_pdu(smb2, pdu);
        if (smb2->queue_rejected) {
                free(trunc_data);
                return -EIO;
        }

        return 0;
}

/* *new_name* is used for both renaming and creating hard links */
struct new_name_cb_data {
        uint8_t *newpath;
        smb2_command_cb cb;
        void *cb_data;
        uint32_t status;
        /*
         * Number of compound PDUs that still hold a pointer to this
         * structure; see create_cb_data.pending for the discipline.
         */
        int pending;
};

static void free_new_name_data(struct new_name_cb_data *new_name_data)
{
        free(new_name_data->newpath);
        free(new_name_data);
}

static void
new_name_complete(struct smb2_context *smb2,
                  struct new_name_cb_data *new_name_data)
{
        if (new_name_data->status != SMB2_STATUS_SUCCESS) {
                smb2_set_nterror(smb2, new_name_data->status, "Rename failed with "
                                 "(0x%08x) %s", new_name_data->status,
                                 nterror_to_str(new_name_data->status));
        }

        new_name_data->cb(smb2, -nterror_to_errno(new_name_data->status),
                        NULL, new_name_data->cb_data);
        free_new_name_data(new_name_data);
}

static void
new_name_unref(struct smb2_context *smb2,
               struct new_name_cb_data *new_name_data)
{
        if (--new_name_data->pending == 0) {
                new_name_complete(smb2, new_name_data);
        }
}

static void
new_name_cb_3(struct smb2_context *smb2, int status,
           void *command_data _U_, void *private_data)
{
        struct new_name_cb_data *new_name_data = private_data;

        if (new_name_data->status == SMB2_STATUS_SUCCESS) {
                new_name_data->status = status;
        }
        new_name_unref(smb2, new_name_data);
}

static void
new_name_cb_2(struct smb2_context *smb2, int status,
           void *command_data _U_, void *private_data)
{
        struct new_name_cb_data *new_name_data = private_data;

        if (new_name_data->status == SMB2_STATUS_SUCCESS) {
                new_name_data->status = status;
        }
        new_name_unref(smb2, new_name_data);
}

static void
new_name_cb_1(struct smb2_context *smb2, int status,
           void *command_data _U_, void *private_data)
{
        struct new_name_cb_data *new_name_data = private_data;

        if (new_name_data->status == SMB2_STATUS_SUCCESS) {
                new_name_data->status = status;
        }
        new_name_unref(smb2, new_name_data);
}

static int
smb2_new_name_async(struct smb2_context *smb2, const char *oldpath,
                    const char *newpath, uint8_t file_info_class,
                    uint32_t desired_access, uint8_t replace_if_exist,
                    smb2_command_cb cb, void *cb_data)
{
        struct new_name_cb_data *new_name_data;
        struct smb2_create_request cr_req;
        struct smb2_set_info_request si_req;
        struct smb2_close_request cl_req;
        struct smb2_pdu *pdu, *next_pdu;
        struct smb2_file_rename_info rn_info;
        struct smb2_file_link_info ln_info;
        uint8_t *ptr;

        if (smb2 == NULL) {
                return -EINVAL;
        }

        new_name_data = calloc(1, sizeof(struct new_name_cb_data));
        if (new_name_data == NULL) {
                smb2_set_error(smb2, "Failed to allocate new_name_data");
                return -ENOMEM;
        }

        new_name_data->cb = cb;
        new_name_data->cb_data = cb_data;
        new_name_data->newpath = (uint8_t *)strdup(newpath);
        if (new_name_data->newpath == NULL) {
                free_new_name_data(new_name_data);
                smb2_set_error(smb2, "Failed to allocate new_name_data->newpath");
                return -ENOMEM;
        }
        for (ptr = new_name_data->newpath; *ptr; ptr++) {
                if (*ptr == '/') {
                        *ptr = '\\';
                }
        }

        /* CREATE command */
        memset(&cr_req, 0, sizeof(struct smb2_create_request));
        cr_req.requested_oplock_level = SMB2_OPLOCK_LEVEL_NONE;
        cr_req.impersonation_level = SMB2_IMPERSONATION_IMPERSONATION;
        cr_req.desired_access = desired_access;
        cr_req.file_attributes = 0;
        cr_req.share_access = SMB2_FILE_SHARE_READ | SMB2_FILE_SHARE_WRITE | SMB2_FILE_SHARE_DELETE;
        cr_req.create_disposition = SMB2_FILE_OPEN;
        cr_req.create_options = SMB2_FILE_OPEN_REPARSE_POINT;
        cr_req.name = oldpath;

        pdu = smb2_cmd_create_async(smb2, &cr_req, new_name_cb_1, new_name_data);
        if (pdu == NULL) {
                smb2_set_error(smb2, "Failed to create create command");
                free_new_name_data(new_name_data);
                return -EINVAL;
        }

        /* SET INFO command */
        memset(&si_req, 0, sizeof(struct smb2_set_info_request));
        si_req.info_type = SMB2_0_INFO_FILE;
        si_req.file_info_class = file_info_class;
        si_req.additional_information = 0;
        memcpy(si_req.file_id, compound_file_id, SMB2_FD_SIZE);
        if (file_info_class == SMB2_FILE_LINK_INFORMATION) {
                ln_info.replace_if_exist = replace_if_exist;
                ln_info.file_name = new_name_data->newpath;
                si_req.input_data = &ln_info;
        } else {
                rn_info.replace_if_exist = replace_if_exist;
                rn_info.file_name = new_name_data->newpath;
                si_req.input_data = &rn_info;
        }

        next_pdu = smb2_cmd_set_info_async(smb2, &si_req,
                                           new_name_cb_2, new_name_data);
        if (next_pdu == NULL) {
                smb2_set_error(smb2, "Failed to create set command. %s",
                               smb2_get_error(smb2));
                free_new_name_data(new_name_data);
                smb2_free_pdu(smb2, pdu);
                return -EINVAL;
        }
        smb2_add_compound_pdu(smb2, pdu, next_pdu);

        /* CLOSE command */
        memset(&cl_req, 0, sizeof(struct smb2_close_request));
        cl_req.flags = SMB2_CLOSE_FLAG_POSTQUERY_ATTRIB;
        memcpy(cl_req.file_id, compound_file_id, SMB2_FD_SIZE);

        next_pdu = smb2_cmd_close_async(smb2, &cl_req, new_name_cb_3, new_name_data);
        if (next_pdu == NULL) {
                free_new_name_data(new_name_data);
                smb2_free_pdu(smb2, pdu);
                return -EINVAL;
        }
        smb2_add_compound_pdu(smb2, pdu, next_pdu);

        /* create + set info + close */
        new_name_data->pending = 3;
        smb2_queue_pdu(smb2, pdu);
        if (smb2->queue_rejected) {
                free_new_name_data(new_name_data);
                return -EIO;
        }

        return 0;
}

int
smb2_rename2_async(struct smb2_context *smb2, const char *oldpath,
                   const char *newpath, uint32_t flags,
                   smb2_command_cb cb, void *cb_data)
{
        if (flags & ~SMB2_RENAME_REPLACE_IF_EXISTS) {
                smb2_set_error(smb2, "Unknown rename flags 0x%08x", flags);
                return -EINVAL;
        }

        return smb2_new_name_async(smb2, oldpath, newpath,
                                   SMB2_FILE_RENAME_INFORMATION,
                                   SMB2_GENERIC_READ |
                                   SMB2_FILE_READ_ATTRIBUTES |
                                   SMB2_DELETE,
                                   !!(flags & SMB2_RENAME_REPLACE_IF_EXISTS),
                                   cb, cb_data);
}

int
smb2_rename_async(struct smb2_context *smb2, const char *oldpath,
                  const char *newpath, smb2_command_cb cb, void *cb_data)
{
        return smb2_rename2_async(smb2, oldpath, newpath, 0, cb, cb_data);
}

int
smb2_link_async(struct smb2_context *smb2, const char *oldpath,
                const char *newpath, smb2_command_cb cb, void *cb_data)
{
        /* Unlike rename, creating a hard link does not need SMB2_DELETE
         * access to the source file. */
        return smb2_new_name_async(smb2, oldpath, newpath,
                                   SMB2_FILE_LINK_INFORMATION,
                                   SMB2_FILE_READ_ATTRIBUTES, 0,
                                   cb, cb_data);
}

static void
ftrunc_cb_1(struct smb2_context *smb2, int status,
            void *command_data _U_, void *private_data)
{
        struct create_cb_data *cb_data = private_data;

        if (status != SMB2_STATUS_SUCCESS) {
                smb2_set_nterror(smb2, status, "Truncate failed with "
                                 "(0x%08x) %s", status, nterror_to_str(status));
        }
        cb_data->cb(smb2, -nterror_to_errno(status),
                    NULL, cb_data->cb_data);
        free(cb_data);
}

int
smb2_ftruncate_async(struct smb2_context *smb2, struct smb2fh *fh,
                     uint64_t length, smb2_command_cb cb, void *cb_data)
{
        struct create_cb_data *create_data;
        struct smb2_set_info_request req;
        struct smb2_file_end_of_file_info eofi _U_;
        struct smb2_pdu *pdu;

        if (smb2 == NULL) {
                return -EINVAL;
        }
        if (fh == NULL) {
                smb2_set_error(smb2, "File handle was NULL");
                return -EINVAL;
        }

        create_data = calloc(1, sizeof(struct create_cb_data));
        if (create_data == NULL) {
                smb2_set_error(smb2, "Failed to allocate create_data");
                return -ENOMEM;
        }

        create_data->cb = cb;
        create_data->cb_data = cb_data;

        eofi.end_of_file = length;

        memset(&req, 0, sizeof(struct smb2_set_info_request));
        req.info_type = SMB2_0_INFO_FILE;
        req.file_info_class = SMB2_FILE_END_OF_FILE_INFORMATION;
        req.additional_information = 0;
        memcpy(req.file_id, fh->file_id, SMB2_FD_SIZE);
        req.input_data = &eofi;

        pdu = smb2_cmd_set_info_async(smb2, &req, ftrunc_cb_1, create_data);
        smb2_set_tree_id_for_pdu(smb2, pdu, file_handle_tree_id(smb2, fh));
        if (pdu == NULL) {
                smb2_set_error(smb2, "Failed to create set info command");
                free(create_data);
                return -ENOMEM;
        }
        smb2_queue_pdu(smb2, pdu);
        if (smb2->queue_rejected) {
                free(create_data);
                return -EIO;
        }

        return 0;
}

struct symlink_cb_data {
        smb2_command_cb cb;
        void *cb_data;

        uint32_t status;
        /*
         * The reparse buffer we hand to the ioctl is not owned by the pdu,
         * so we have to keep it alive until the whole compound is done.
         */
        uint8_t *reparse;
        /*
         * If we managed to create the placeholder but then failed to turn
         * it into a symlink we have to remove it again, so remember the
         * path and the error that made us give up.
         */
        int created;
        int is_dir;
        char *linkpath;
        char *error;
        /*
         * Number of compound PDUs that still hold a pointer to this
         * structure; see create_cb_data.pending for the discipline. The
         * failure-path cleanup unlink holds one reference too.
         */
        int pending;
};

static void symlink_cleanup_cb(struct smb2_context *smb2, int status,
                               void *command_data, void *private_data);

static void
free_symlink_data(struct symlink_cb_data *cb_data)
{
        free(cb_data->error);
        free(cb_data->linkpath);
        free(cb_data->reparse);
        free(cb_data);
}

static void
symlink_finish(struct smb2_context *smb2, struct symlink_cb_data *cb_data)
{
        /* The cleanup unlink will have overwritten the error that
         * actually made us fail, so put it back. */
        if (cb_data->error) {
                smb2_set_error(smb2, "%s", cb_data->error);
        }
        cb_data->cb(smb2, -nterror_to_errno(cb_data->status),
                    NULL, cb_data->cb_data);
        free_symlink_data(cb_data);
}

static void
symlink_complete(struct smb2_context *smb2, struct symlink_cb_data *cb_data)
{
        if (cb_data->status != SMB2_STATUS_SUCCESS && cb_data->created) {
                /*
                 * We created the placeholder but never got to turn it into
                 * a symlink. Do not leave an empty file or directory
                 * behind. Transfer our reference to the cleanup unlink;
                 * its completion callback drops it again.
                 */
                cb_data->error = strdup(smb2_get_error(smb2));
                cb_data->created = 0;
                cb_data->pending = 1;
                if (smb2_unlink_internal(smb2, cb_data->linkpath,
                                         cb_data->is_dir,
                                         symlink_cleanup_cb, cb_data) == 0) {
                        return;
                }
                cb_data->pending = 0;
        }

        symlink_finish(smb2, cb_data);
}

static void
symlink_unref(struct smb2_context *smb2, struct symlink_cb_data *cb_data)
{
        if (--cb_data->pending == 0) {
                symlink_complete(smb2, cb_data);
        }
}

static void
symlink_cleanup_cb(struct smb2_context *smb2, int status _U_,
                   void *command_data _U_, void *private_data)
{
        /* Whether or not we managed to remove the placeholder again, the
         * error we report is the one that made the symlink fail. */
        symlink_unref(smb2, private_data);
}

static void
symlink_cb_1(struct smb2_context *smb2, int status,
             void *command_data _U_, void *private_data)
{
        struct symlink_cb_data *cb_data = private_data;

        if (status != SMB2_STATUS_SUCCESS) {
                smb2_set_nterror(smb2, status, "%s", nterror_to_str(status));
        } else {
                cb_data->created = 1;
        }
        if (cb_data->status == SMB2_STATUS_SUCCESS) {
                cb_data->status = status;
        }
        symlink_unref(smb2, cb_data);
}

static void
symlink_cb_2(struct smb2_context *smb2, int status,
             void *command_data, void *private_data)
{
        struct symlink_cb_data *cb_data = private_data;
        struct smb2_ioctl_reply *rep = command_data;

        if (status != SMB2_STATUS_SUCCESS &&
            cb_data->status == SMB2_STATUS_SUCCESS) {
                smb2_set_nterror(smb2, status, "Failed to set the reparse "
                                 "point: %s", nterror_to_str(status));
        }
        if (cb_data->status == SMB2_STATUS_SUCCESS) {
                cb_data->status = status;
        }
        if (smb2_reply_has_output(status, rep)) {
                smb2_free_data(smb2, rep->output);
        }
        symlink_unref(smb2, cb_data);
}

static void
symlink_cb_3(struct smb2_context *smb2, int status,
             void *command_data _U_, void *private_data)
{
        struct symlink_cb_data *cb_data = private_data;

        if (cb_data->status == SMB2_STATUS_SUCCESS) {
                cb_data->status = status;
        }
        symlink_unref(smb2, cb_data);
}

/*
 * Is this target an absolute path on the server, as opposed to one that
 * is relative to the directory the link lives in ? Absolute means either
 * a drive relative path such as "c:\dir" or one that starts at the root
 * of the current volume.
 */
static int
symlink_target_is_absolute(const char *target)
{
        if (target[0] == '\\') {
                return 1;
        }
        if (((target[0] >= 'a' && target[0] <= 'z') ||
             (target[0] >= 'A' && target[0] <= 'Z')) &&
            target[1] == ':') {
                return 1;
        }
        return 0;
}

int
smb2_symlink_async(struct smb2_context *smb2, const char *target,
                   const char *linkpath, uint32_t flags,
                   smb2_command_cb cb, void *cb_data)
{
        struct symlink_cb_data *symlink_data;
        struct smb2_create_request cr_req;
        struct smb2_ioctl_request io_req;
        struct smb2_close_request cl_req;
        struct smb2_reparse_data_buffer rp;
        struct smb2_iovec vec;
        struct smb2_pdu *pdu, *next_pdu;
        char *printname = NULL, *subname = NULL;
        char *ptr;
        size_t buflen;
        int absolute, len;

        if (smb2 == NULL) {
                return -EINVAL;
        }
        if (target == NULL || target[0] == 0 ||
            linkpath == NULL || linkpath[0] == 0) {
                smb2_set_error(smb2, "Target and linkpath are required");
                return -EINVAL;
        }

        symlink_data = calloc(1, sizeof(struct symlink_cb_data));
        if (symlink_data == NULL) {
                smb2_set_error(smb2, "Failed to allocate symlink_data");
                return -ENOMEM;
        }
        symlink_data->cb = cb;
        symlink_data->cb_data = cb_data;
        symlink_data->is_dir = !!(flags & SMB2_SYMLINK_DIRECTORY);
        symlink_data->linkpath = strdup(linkpath);
        if (symlink_data->linkpath == NULL) {
                smb2_set_error(smb2, "Failed to allocate linkpath");
                free_symlink_data(symlink_data);
                return -ENOMEM;
        }

        /* The print name is the target the way a user would write it. */
        printname = strdup(target);
        if (printname == NULL) {
                smb2_set_error(smb2, "Failed to allocate print name");
                free_symlink_data(symlink_data);
                return -ENOMEM;
        }
        for (ptr = printname; *ptr; ptr++) {
                if (*ptr == '/') {
                        *ptr = '\\';
                }
        }

        absolute = (flags & SMB2_SYMLINK_ABSOLUTE) ||
                symlink_target_is_absolute(printname);

        /*
         * The substitute name is what the server resolves. An absolute
         * target has to be given as an object manager path.
         */
        if (absolute) {
                const char *prefix = "\\??\\";
                const char *tail = printname;
                size_t size;

                if (!strncmp(tail, "\\\\?\\", 4) || !strncmp(tail, "\\\\.\\", 4)) {
                        tail += 4;
                } else if (!strncmp(tail, "\\\\", 2)) {
                        prefix = "\\??\\UNC\\";
                        tail += 2;
                }
                size = strlen(prefix) + strlen(tail) + 1;
                subname = malloc(size);
                if (subname == NULL) {
                        smb2_set_error(smb2, "Failed to allocate "
                                       "substitute name");
                        free(printname);
                        free_symlink_data(symlink_data);
                        return -ENOMEM;
                }
                snprintf(subname, size, "%s%s", prefix, tail);
        } else {
                subname = strdup(printname);
                if (subname == NULL) {
                        smb2_set_error(smb2, "Failed to allocate "
                                       "substitute name");
                        free(printname);
                        free_symlink_data(symlink_data);
                        return -ENOMEM;
                }
        }

        memset(&rp, 0, sizeof(rp));
        rp.reparse_tag = SMB2_REPARSE_TAG_SYMLINK;
        rp.symlink.flags = absolute ? 0 : SMB2_SYMLINK_FLAG_RELATIVE;
        rp.symlink.subname = subname;
        rp.symlink.printname = printname;

        /*
         * Each utf8 byte produces at most one utf16 code unit, so this is
         * always enough for the fixed fields, the two names and their nul
         * terminators.
         */
        buflen = 24 + 2 * (strlen(subname) + strlen(printname));
        symlink_data->reparse = calloc(1, buflen);
        if (symlink_data->reparse == NULL) {
                smb2_set_error(smb2, "Failed to allocate reparse buffer");
                free(subname);
                free(printname);
                free_symlink_data(symlink_data);
                return -ENOMEM;
        }
        vec.buf = symlink_data->reparse;
        vec.len = buflen;
        vec.free = NULL;

        len = smb2_encode_reparse_data_buffer(smb2, &rp, &vec);
        free(subname);
        free(printname);
        if (len < 0) {
                free_symlink_data(symlink_data);
                return -EINVAL;
        }

        /* CREATE the file or directory that will carry the reparse point */
        memset(&cr_req, 0, sizeof(struct smb2_create_request));
        cr_req.requested_oplock_level = SMB2_OPLOCK_LEVEL_NONE;
        cr_req.impersonation_level = SMB2_IMPERSONATION_IMPERSONATION;
        cr_req.desired_access = SMB2_FILE_WRITE_ATTRIBUTES |
                SMB2_FILE_WRITE_DATA | SMB2_DELETE | SMB2_SYNCHRONIZE;
        cr_req.file_attributes = 0;
        cr_req.share_access = SMB2_FILE_SHARE_READ | SMB2_FILE_SHARE_WRITE |
                SMB2_FILE_SHARE_DELETE;
        cr_req.create_disposition = SMB2_FILE_CREATE;
        cr_req.create_options = SMB2_FILE_OPEN_REPARSE_POINT |
                ((flags & SMB2_SYMLINK_DIRECTORY) ?
                 SMB2_FILE_DIRECTORY_FILE : SMB2_FILE_NON_DIRECTORY_FILE);
        cr_req.name = linkpath;

        pdu = smb2_cmd_create_async(smb2, &cr_req, symlink_cb_1, symlink_data);
        if (pdu == NULL) {
                smb2_set_error(smb2, "Failed to create create command");
                free_symlink_data(symlink_data);
                return -EINVAL;
        }

        /* IOCTL command to turn it into a symlink */
        memset(&io_req, 0, sizeof(struct smb2_ioctl_request));
        io_req.ctl_code = SMB2_FSCTL_SET_REPARSE_POINT;
        memcpy(io_req.file_id, compound_file_id, SMB2_FD_SIZE);
        io_req.input_count = len;
        io_req.input = symlink_data->reparse;
        io_req.flags = SMB2_0_IOCTL_IS_FSCTL;

        next_pdu = smb2_cmd_ioctl_async(smb2, &io_req, symlink_cb_2,
                                        symlink_data);
        if (next_pdu == NULL) {
                smb2_set_error(smb2, "Failed to create ioctl command");
                smb2_free_pdu(smb2, pdu);
                free_symlink_data(symlink_data);
                return -EINVAL;
        }
        smb2_add_compound_pdu(smb2, pdu, next_pdu);

        /* CLOSE command */
        memset(&cl_req, 0, sizeof(struct smb2_close_request));
        cl_req.flags = SMB2_CLOSE_FLAG_POSTQUERY_ATTRIB;
        memcpy(cl_req.file_id, compound_file_id, SMB2_FD_SIZE);

        next_pdu = smb2_cmd_close_async(smb2, &cl_req, symlink_cb_3,
                                        symlink_data);
        if (next_pdu == NULL) {
                smb2_set_error(smb2, "Failed to create close command");
                smb2_free_pdu(smb2, pdu);
                free_symlink_data(symlink_data);
                return -EINVAL;
        }
        smb2_add_compound_pdu(smb2, pdu, next_pdu);

        /* create + ioctl + close */
        symlink_data->pending = 3;
        smb2_queue_pdu(smb2, pdu);
        if (smb2->queue_rejected) {
                free_symlink_data(symlink_data);
                return -EIO;
        }

        return 0;
}

struct readlink_cb_data {
        smb2_command_cb cb;
        void *cb_data;

        uint32_t status;
        struct smb2_reparse_data_buffer *reparse;
        /*
         * Number of compound PDUs that still hold a pointer to this
         * structure; see create_cb_data.pending for the discipline.
         */
        int pending;
};

/*
 * Strip the "\??\" prefix that windows puts in front of an absolute
 * substitute name. It is an object manager path and means nothing to us.
 */
static char *
readlink_strip_nt_prefix(char *name)
{
        if (name && !strncmp(name, "\\??\\", 4)) {
                return name + 4;
        }
        return name;
}

static void
readlink_complete(struct smb2_context *smb2, struct readlink_cb_data *cb_data)
{
        struct smb2_reparse_data_buffer *rp = cb_data->reparse;
        char *target = NULL;
        int rc;

        rc = -nterror_to_errno(cb_data->status);
        if (rc == 0 && rp == NULL) {
                smb2_set_error(smb2, "No reparse data in reply");
                rc = -EIO;
        }
        if (rc == 0) {
                switch (rp->reparse_tag) {
                case SMB2_REPARSE_TAG_SYMLINK:
                case SMB2_REPARSE_TAG_MOUNT_POINT:
                        /*
                         * The print name is the human readable form of the
                         * target. It is optional so fall back to the
                         * substitute name when it is not there.
                         */
                        if (rp->symlink.printname &&
                            rp->symlink.printname[0]) {
                                target = rp->symlink.printname;
                        } else {
                                target = readlink_strip_nt_prefix(
                                                rp->symlink.subname);
                        }
                        break;
                case SMB2_REPARSE_TAG_LX_SYMLINK:
                        target = rp->lx_symlink.target;
                        break;
                default:
                        /*
                         * Some other kind of reparse point. Most of them
                         * are filter driver private data on a file that is
                         * otherwise perfectly normal, so this is the same
                         * error posix readlink() returns for a non-link.
                         */
                        smb2_set_error(smb2, "Reparse point tag 0x%08x is "
                                       "not a link", rp->reparse_tag);
                        rc = -EINVAL;
                        break;
                }
        }
        cb_data->cb(smb2, rc, target, cb_data->cb_data);
        smb2_free_data(smb2, rp);
        free(cb_data);
}

static void
readlink_unref(struct smb2_context *smb2, struct readlink_cb_data *cb_data)
{
        if (--cb_data->pending == 0) {
                readlink_complete(smb2, cb_data);
        }
}

static void
readlink_cb_3(struct smb2_context *smb2, int status,
            void *command_data _U_, void *private_data)
{
        struct readlink_cb_data *cb_data = private_data;

        if (cb_data->status == SMB2_STATUS_SUCCESS) {
                cb_data->status = status;
        }
        readlink_unref(smb2, cb_data);
}

static void
readlink_cb_2(struct smb2_context *smb2, int status,
            void *command_data, void *private_data)
{
        struct readlink_cb_data *cb_data = private_data;
        struct smb2_ioctl_reply *rep = command_data;

        if (cb_data->status == SMB2_STATUS_SUCCESS) {
                cb_data->status = status;
        }
        if (status == SMB2_STATUS_NOT_A_REPARSE_POINT) {
                smb2_set_error(smb2, "Not a reparse point");
        }
        if (status == SMB2_STATUS_SUCCESS) {
                cb_data->reparse = rep->output;
        } else if (smb2_reply_has_output(status, rep)) {
                smb2_free_data(smb2, rep->output);
        }
        readlink_unref(smb2, cb_data);
}

static void
readlink_cb_1(struct smb2_context *smb2, int status,
            void *command_data _U_, void *private_data)
{
        struct readlink_cb_data *cb_data = private_data;

        if (status != SMB2_STATUS_SUCCESS) {
                smb2_set_nterror(smb2, status, "%s", nterror_to_str(status));
        }
        if (cb_data->status == SMB2_STATUS_SUCCESS) {
                cb_data->status = status;
        }
        readlink_unref(smb2, cb_data);
}

int
smb2_readlink_async(struct smb2_context *smb2, const char *path,
                    smb2_command_cb cb, void *cb_data)
{
        struct readlink_cb_data *readlink_data;
        struct smb2_create_request cr_req;
        struct smb2_ioctl_request io_req;
        struct smb2_close_request cl_req;
        struct smb2_pdu *pdu, *next_pdu;

        if (smb2 == NULL) {
                return -EINVAL;
        }

        readlink_data = calloc(1, sizeof(struct readlink_cb_data));
        if (readlink_data == NULL) {
                smb2_set_error(smb2, "Failed to allocate readlink_data");
                return -ENOMEM;
        }

        readlink_data->cb = cb;
        readlink_data->cb_data = cb_data;

        /* CREATE command */
        memset(&cr_req, 0, sizeof(struct smb2_create_request));
        cr_req.requested_oplock_level = SMB2_OPLOCK_LEVEL_NONE;
        cr_req.impersonation_level = SMB2_IMPERSONATION_IMPERSONATION;
        cr_req.desired_access = SMB2_FILE_READ_ATTRIBUTES;
        cr_req.file_attributes = 0;
        cr_req.share_access = SMB2_FILE_SHARE_READ | SMB2_FILE_SHARE_WRITE |
                SMB2_FILE_SHARE_DELETE;
        cr_req.create_disposition = SMB2_FILE_OPEN;
        cr_req.create_options = SMB2_FILE_OPEN_REPARSE_POINT;
        cr_req.name = path;

        pdu = smb2_cmd_create_async(smb2, &cr_req, readlink_cb_1, readlink_data);
        if (pdu == NULL) {
                smb2_set_error(smb2, "Failed to create create command");
                free(readlink_data);
                return -EINVAL;
        }

        /* IOCTL command */
        memset(&io_req, 0, sizeof(struct smb2_ioctl_request));
        io_req.ctl_code = SMB2_FSCTL_GET_REPARSE_POINT;
        memcpy(io_req.file_id, compound_file_id, SMB2_FD_SIZE);
        io_req.input_count = 0;
        io_req.input = NULL;
        io_req.flags = SMB2_0_IOCTL_IS_FSCTL;

        next_pdu = smb2_cmd_ioctl_async(smb2, &io_req, readlink_cb_2,
                                        readlink_data);
        if (next_pdu == NULL) {
                free(readlink_data);
                smb2_free_pdu(smb2, pdu);
                return -EINVAL;
        }
        smb2_add_compound_pdu(smb2, pdu, next_pdu);

        /* CLOSE command */
        memset(&cl_req, 0, sizeof(struct smb2_close_request));
        cl_req.flags = SMB2_CLOSE_FLAG_POSTQUERY_ATTRIB;
        memcpy(cl_req.file_id, compound_file_id, SMB2_FD_SIZE);

        next_pdu = smb2_cmd_close_async(smb2, &cl_req, readlink_cb_3,
                                        readlink_data);
        if (next_pdu == NULL) {
                free(readlink_data);
                smb2_free_pdu(smb2, pdu);
                return -EINVAL;
        }
        smb2_add_compound_pdu(smb2, pdu, next_pdu);

        /* create + ioctl + close */
        readlink_data->pending = 3;
        smb2_queue_pdu(smb2, pdu);
        if (smb2->queue_rejected) {
                free(readlink_data);
                return -EIO;
        }

        return 0;
}

struct smb2_ioctl_cb_data {
        smb2_command_cb cb;
        void *cb_data;
        uint8_t *input;
        struct smb2_pdu *pdu;
};

static void
smb2_ioctl_output_cb(struct smb2_context *smb2, int status,
                     void *command_data, void *private_data)
{
        struct smb2_ioctl_cb_data *ioctl_data = private_data;
        void *output = NULL;

        if (status != SMB2_STATUS_SUCCESS) {
                smb2_set_nterror(smb2, status, "%s", nterror_to_str(status));
        }

        /*
         * command_data is only a valid struct smb2_ioctl_reply* when the
         * reply used the IOCTL reply format. On success that is always the
         * case; on error only when pdu->ioctl_reply_format is set (see
         * smb2_is_error_response() in pdu.c). Any other error reply is
         * struct smb2_error_reply* and must not be read as an ioctl reply.
         */
        if (status == SMB2_STATUS_SUCCESS ||
            ioctl_data->pdu->ioctl_reply_format) {
                struct smb2_ioctl_reply *rep = command_data;

                if (rep != NULL) {
                        output = rep->output;
                }
        } else if (smb2_reply_has_output(status, command_data)) {
                struct smb2_ioctl_reply *rep = command_data;

                smb2_free_data(smb2, rep->output);
        }

        ioctl_data->cb(smb2, -nterror_to_errno(status), output,
                       ioctl_data->cb_data);
        free(ioctl_data->input);
        free(ioctl_data);
}

static int
smb2_encode_copychunk_input(struct smb2_context *smb2,
                            const struct smb2_srv_copychunk_resume_key *resume_key,
                            const struct smb2_srv_copychunk *chunks,
                            uint32_t chunk_count,
                            uint8_t **input,
                            uint32_t *input_count)
{
        struct smb2_iovec iov;
        uint32_t i;

        if (resume_key == NULL) {
                smb2_set_error(smb2, "Resume key was NULL");
                return -EINVAL;
        }
        if (chunk_count == 0) {
                smb2_set_error(smb2, "Chunk count must be non-zero");
                return -EINVAL;
        }
        if (chunks == NULL) {
                smb2_set_error(smb2, "Chunk array was NULL");
                return -EINVAL;
        }
        if (chunk_count > ((UINT32_MAX - 32) / 24)) {
                smb2_set_error(smb2, "Chunk count too large");
                return -EINVAL;
        }

        *input_count = 32 + (chunk_count * 24);
        *input = calloc(*input_count, sizeof(uint8_t));
        if (*input == NULL) {
                smb2_set_error(smb2, "Failed to allocate copychunk input");
                return -ENOMEM;
        }

        memset(&iov, 0, sizeof(iov));
        iov.buf = *input;
        iov.len = *input_count;

        memcpy(iov.buf, resume_key->resume_key,
               SMB2_SRV_COPYCHUNK_RESUME_KEY_SIZE);
        smb2_set_uint32(&iov, 24, chunk_count);

        for (i = 0; i < chunk_count; i++) {
                uint32_t offset = 32 + (i * 24);

                smb2_set_uint64(&iov, offset + 0, chunks[i].source_offset);
                smb2_set_uint64(&iov, offset + 8, chunks[i].target_offset);
                smb2_set_uint32(&iov, offset + 16, chunks[i].length);
                smb2_set_uint32(&iov, offset + 20, chunks[i].reserved);
        }

        return 0;
}

static int
smb2_copychunk_submit_async(struct smb2_context *smb2,
                            uint32_t ctl_code,
                            const struct smb2_srv_copychunk_resume_key *resume_key,
                            struct smb2fh *dstfh,
                            const struct smb2_srv_copychunk *chunks,
                            uint32_t chunk_count,
                            smb2_command_cb cb, void *cb_data)
{
        struct smb2_ioctl_cb_data *ioctl_data;
        struct smb2_ioctl_request req;
        struct smb2_pdu *pdu;
        uint32_t input_count;
        int ret;

        if (smb2 == NULL) {
                return -EINVAL;
        }
        if (dstfh == NULL) {
                smb2_set_error(smb2, "Destination file handle was NULL");
                return -EINVAL;
        }
        if (ctl_code != SMB2_FSCTL_SRV_COPYCHUNK &&
            ctl_code != SMB2_FSCTL_SRV_COPYCHUNK_WRITE) {
                smb2_set_error(smb2, "Invalid copychunk ctl_code: 0x%08x",
                               ctl_code);
                return -EINVAL;
        }

        ioctl_data = calloc(1, sizeof(struct smb2_ioctl_cb_data));
        if (ioctl_data == NULL) {
                smb2_set_error(smb2, "Failed to allocate ioctl_data");
                return -ENOMEM;
        }

        ret = smb2_encode_copychunk_input(smb2, resume_key, chunks,
                                          chunk_count, &ioctl_data->input,
                                          &input_count);
        if (ret != 0) {
                free(ioctl_data);
                return ret;
        }

        ioctl_data->cb = cb;
        ioctl_data->cb_data = cb_data;

        memset(&req, 0, sizeof(req));
        req.ctl_code = ctl_code;
        memcpy(req.file_id, dstfh->file_id, SMB2_FD_SIZE);
        req.input_count = input_count;
        req.input = ioctl_data->input;
        req.flags = SMB2_0_IOCTL_IS_FSCTL;

        pdu = smb2_cmd_ioctl_async(smb2, &req, smb2_ioctl_output_cb,
                                   ioctl_data);
        if (pdu == NULL) {
                free(ioctl_data->input);
                free(ioctl_data);
                return -EINVAL;
        }
        ioctl_data->pdu = pdu;
        smb2_set_tree_id_for_pdu(smb2, pdu, file_handle_tree_id(smb2, dstfh));
        smb2_queue_pdu(smb2, pdu);
        if (smb2->queue_rejected) {
                free(ioctl_data->input);
                free(ioctl_data);
                return -EIO;
        }

        return 0;
}

int
smb2_request_resume_key_async(struct smb2_context *smb2, struct smb2fh *fh,
                              smb2_command_cb cb, void *cb_data)
{
        struct smb2_ioctl_cb_data *ioctl_data;
        struct smb2_ioctl_request req;
        struct smb2_pdu *pdu;

        if (smb2 == NULL) {
                return -EINVAL;
        }
        if (fh == NULL) {
                smb2_set_error(smb2, "File handle was NULL");
                return -EINVAL;
        }

        ioctl_data = calloc(1, sizeof(struct smb2_ioctl_cb_data));
        if (ioctl_data == NULL) {
                smb2_set_error(smb2, "Failed to allocate ioctl_data");
                return -ENOMEM;
        }
        ioctl_data->cb = cb;
        ioctl_data->cb_data = cb_data;

        memset(&req, 0, sizeof(req));
        req.ctl_code = SMB2_FSCTL_SRV_REQUEST_RESUME_KEY;
        memcpy(req.file_id, fh->file_id, SMB2_FD_SIZE);
        req.flags = SMB2_0_IOCTL_IS_FSCTL;

        pdu = smb2_cmd_ioctl_async(smb2, &req, smb2_ioctl_output_cb,
                                   ioctl_data);
        if (pdu == NULL) {
                free(ioctl_data);
                return -EINVAL;
        }
        ioctl_data->pdu = pdu;
        smb2_set_tree_id_for_pdu(smb2, pdu, file_handle_tree_id(smb2, fh));
        smb2_queue_pdu(smb2, pdu);
        if (smb2->queue_rejected) {
                free(ioctl_data);
                return -EIO;
        }

        return 0;
}

int
smb2_copychunk_async(struct smb2_context *smb2,
                     uint32_t ctl_code,
                     const struct smb2_srv_copychunk_resume_key *resume_key,
                     struct smb2fh *dstfh,
                     const struct smb2_srv_copychunk *chunks,
                     uint32_t chunk_count,
                     smb2_command_cb cb, void *cb_data)
{
        return smb2_copychunk_submit_async(smb2, ctl_code, resume_key, dstfh,
                                           chunks, chunk_count, cb, cb_data);
}

struct smb2_server_side_copy_data {
        smb2_command_cb cb;
        void *cb_data;
        struct smb2fh *dstfh;
        uint32_t ctl_code;
        uint32_t chunk_count;
        struct smb2_srv_copychunk *chunks;
};

static void
smb2_server_side_copy_resume_key_cb(struct smb2_context *smb2, int status,
                                    void *command_data, void *private_data)
{
        struct smb2_server_side_copy_data *copy_data = private_data;
        int ret;

        if (status != 0) {
                copy_data->cb(smb2, status, NULL, copy_data->cb_data);
                free(copy_data->chunks);
                free(copy_data);
                return;
        }

        ret = smb2_copychunk_submit_async(smb2, copy_data->ctl_code,
                                          command_data, copy_data->dstfh,
                                          copy_data->chunks,
                                          copy_data->chunk_count,
                                          copy_data->cb,
                                          copy_data->cb_data);
        smb2_free_data(smb2, command_data);
        if (ret != 0) {
                copy_data->cb(smb2, ret, NULL, copy_data->cb_data);
        }
        free(copy_data->chunks);
        free(copy_data);
}

int
smb2_server_side_copy_async(struct smb2_context *smb2,
                            uint32_t ctl_code,
                            struct smb2fh *srcfh, struct smb2fh *dstfh,
                            const struct smb2_srv_copychunk *chunks,
                            uint32_t chunk_count,
                            smb2_command_cb cb, void *cb_data)
{
        struct smb2_server_side_copy_data *copy_data;
        int ret;

        if (smb2 == NULL) {
                return -EINVAL;
        }
        if (srcfh == NULL || dstfh == NULL) {
                smb2_set_error(smb2, "File handle was NULL");
                return -EINVAL;
        }
        if (chunk_count == 0) {
                smb2_set_error(smb2, "Chunk count must be non-zero");
                return -EINVAL;
        }
        if (chunks == NULL) {
                smb2_set_error(smb2, "Chunk array was NULL");
                return -EINVAL;
        }
        if (ctl_code != SMB2_FSCTL_SRV_COPYCHUNK &&
            ctl_code != SMB2_FSCTL_SRV_COPYCHUNK_WRITE) {
                smb2_set_error(smb2, "Invalid copychunk ctl_code: 0x%08x",
                               ctl_code);
                return -EINVAL;
        }

        copy_data = calloc(1, sizeof(struct smb2_server_side_copy_data));
        if (copy_data == NULL) {
                smb2_set_error(smb2, "Failed to allocate copy_data");
                return -ENOMEM;
        }

        copy_data->chunks = calloc(chunk_count,
                                   sizeof(struct smb2_srv_copychunk));
        if (copy_data->chunks == NULL) {
                free(copy_data);
                smb2_set_error(smb2, "Failed to allocate chunk copy");
                return -ENOMEM;
        }

        memcpy(copy_data->chunks, chunks,
               chunk_count * sizeof(struct smb2_srv_copychunk));
        copy_data->cb = cb;
        copy_data->cb_data = cb_data;
        copy_data->dstfh = dstfh;
        copy_data->ctl_code = ctl_code;
        copy_data->chunk_count = chunk_count;

        ret = smb2_request_resume_key_async(smb2, srcfh,
                                            smb2_server_side_copy_resume_key_cb,
                                            copy_data);
        if (ret != 0) {
                free(copy_data->chunks);
                free(copy_data);
        }

        return ret;
}

struct disconnect_data {
        smb2_command_cb cb;
        void *cb_data;
};

static void
disconnect_cb_2(struct smb2_context *smb2, int status,
           void *command_data _U_, void *private_data)
{
        struct disconnect_data *dc_data = private_data;

        dc_data->cb(smb2, 0, NULL, dc_data->cb_data);
        free(dc_data);
        smb2_close_context(smb2);
}

static void
disconnect_cb_1(struct smb2_context *smb2, int status,
           void *command_data _U_, void *private_data)
{
        struct disconnect_data *dc_data = private_data;
        struct smb2_pdu *pdu;

        if (status != SMB2_STATUS_SUCCESS) {
                smb2_set_nterror(smb2, status, "%s", nterror_to_str(status));
                dc_data->cb(smb2, -nterror_to_errno(status), NULL, dc_data->cb_data);
                free(dc_data);
                smb2_close_context(smb2);
                return;
        }
        pdu = smb2_cmd_logoff_async(smb2, disconnect_cb_2, dc_data);
        if (pdu == NULL) {
                dc_data->cb(smb2, -ENOMEM, NULL, dc_data->cb_data);
                free(dc_data);
                smb2_close_context(smb2);
                return;
        }
        smb2_queue_pdu(smb2, pdu);
        if (smb2->queue_rejected) {
                dc_data->cb(smb2, -EIO, NULL, dc_data->cb_data);
                free(dc_data);
                smb2_close_context(smb2);
        }
}

int
smb2_disconnect_share_async(struct smb2_context *smb2,
                            smb2_command_cb cb, void *cb_data)
{
        struct disconnect_data *dc_data;
        struct smb2_pdu *pdu;

        if (smb2 == NULL) {
                return -EINVAL;
        }

        if (!SMB2_VALID_SOCKET(smb2->fd)) {
                smb2_set_error(smb2, "connection is alreeady disconnected or was never connected");
                return -EINVAL;
        }

        dc_data = calloc(1, sizeof(struct disconnect_data));
        if (dc_data == NULL) {
                smb2_set_error(smb2, "Failed to allocate disconnect_data");
                return -ENOMEM;
        }

        dc_data->cb = cb;
        dc_data->cb_data = cb_data;

        pdu = smb2_cmd_tree_disconnect_async(smb2, disconnect_cb_1, dc_data);
        if (pdu == NULL) {
                free(dc_data);
                return -ENOMEM;
        }
        smb2_queue_pdu(smb2, pdu);
        if (smb2->queue_rejected) {
                free(dc_data);
                return -EIO;
        }

        return 0;
}

struct smb2_echo_data {
        smb2_command_cb cb;
        void *cb_data;
};

static void
echo_cb(struct smb2_context *smb2, int status,
           void *command_data _U_, void *private_data)
{
        struct smb2_echo_data *cb_data = private_data;

        if (status != SMB2_STATUS_SUCCESS) {
                smb2_set_nterror(smb2, status, "Echo failed with (0x%08x) %s",
                                 status, nterror_to_str(status));
        }
        cb_data->cb(smb2, -nterror_to_errno(status),
                    NULL, cb_data->cb_data);
        free(cb_data);
}

int
smb2_echo_async(struct smb2_context *smb2,
                smb2_command_cb cb, void *cb_data)
{
        struct smb2_echo_data *echo_data;
        struct smb2_pdu *pdu;

        if (smb2 == NULL) {
                return -EINVAL;
        }

        echo_data = calloc(1, sizeof(struct smb2_echo_data));
        if (echo_data == NULL) {
                smb2_set_error(smb2, "Failed to allocate echo_data");
                return -ENOMEM;
        }

        echo_data->cb = cb;
        echo_data->cb_data = cb_data;

        pdu = smb2_cmd_echo_async(smb2, echo_cb, echo_data);
        if (pdu == NULL) {
                free(echo_data);
                return -ENOMEM;
        }
        /*
         * An ECHO needs no session. Send it outside of ours, as Samba and
         * the Linux client do: older ksmbd does not look the session up and
         * answers unsigned and in the clear.
         */
        pdu->header.session_id = 0;
        pdu->never_sign = 1;
        pdu->seal = 0;
        smb2_queue_pdu(smb2, pdu);
        if (smb2->queue_rejected) {
                free(echo_data);
                return -EIO;
        }

        return 0;
}

uint32_t
smb2_get_max_read_size(struct smb2_context *smb2)
{
        return smb2->max_read_size;
}

uint32_t
smb2_get_max_write_size(struct smb2_context *smb2)
{
        return smb2->max_write_size;
}

smb2_file_id *
smb2_get_file_id(struct smb2fh *fh)
{
        return &fh->file_id;
}

struct smb2fh *
smb2_fh_from_file_id(struct smb2_context *smb2, smb2_file_id *fileid)
{
        struct smb2fh *fh;

        fh = calloc(1, sizeof(struct smb2fh));
        if (fh == NULL) {
                return NULL;
        }
        memcpy(fh->file_id, fileid, SMB2_FD_SIZE);
        if (smb2 && smb2->tree_id_top > 0) {
                fh->has_open_tree_id = 1;
                fh->open_tree_id = smb2_tree_id(smb2);
        }
        if (smb2) {
                smb2_track_fh(smb2, fh);
        }

        return fh;
}

void
smb2_fd_event_callbacks(struct smb2_context *smb2,
                        smb2_change_fd_cb change_fd,
                        smb2_change_events_cb change_events)
{
        smb2->change_fd = change_fd;
        smb2->change_events = change_events;
}

/* The server answers the acknowledgement of a break (MS-SMB2 3.3.5.22)
 * and nobody waits for that answer. */
static void
oplock_break_ack_cb(struct smb2_context *smb2 _U_, int status _U_,
                    void *command_data _U_, void *private_data _U_)
{
}

void
smb2_oplock_break_notify(struct smb2_context *smb2, int status, void *command_data, void *cb_data)
{
        struct smb2_oplock_or_lease_break_reply *rep;
        struct smb2_oplock_break_reply rep_oplock;
        struct smb2_lease_break_reply rep_lease;
        struct smb2_pdu *pdu = NULL;
        uint8_t new_oplock_level = 0;
        uint32_t new_lease_state = 0;

        rep= command_data;


        if (smb2->oplock_or_lease_break_cb) {
                smb2->oplock_or_lease_break_cb(smb2,
                               status, rep, &new_oplock_level, &new_lease_state);
        }
        /* for passthrough case assume the app callback will do everything needed
         */
        if (!smb2->passthrough) {
                if (status) {
                        return;
                } else switch (rep->break_type) {
                        case SMB2_BREAK_TYPE_OPLOCK_NOTIFICATION:
                                memset(&rep_oplock, 0, sizeof(rep_oplock));
                                rep_oplock.oplock_level = new_oplock_level;
                                memcpy(rep_oplock.file_id, rep->lock.oplock.file_id, SMB2_FD_SIZE);
                                pdu = smb2_cmd_oplock_break_reply_async(smb2, &rep_oplock, oplock_break_ack_cb, cb_data);
                                break;
                        case SMB2_BREAK_TYPE_OPLOCK_RESPONSE:
                                break;
                        case SMB2_BREAK_TYPE_LEASE_NOTIFICATION:
                                if (new_lease_state == SMB2_LEASE_STATE_NO_AUTO_ACK) {
                                        /* the app acknowledges explicitly */
                                        break;
                                }
                                if (!(rep->lock.lease.flags &
                                      SMB2_NOTIFY_BREAK_LEASE_FLAG_ACK_REQUIRED)) {
                                        /* the server is not waiting for one */
                                        break;
                                }
                                /* Flags is reserved in the acknowledgement
                                 * and must be 0 (MS-SMB2 2.2.24.2) */
                                memset(&rep_lease, 0, sizeof(rep_lease));
                                rep_lease.lease_state = new_lease_state;
                                memcpy(rep_lease.lease_key, rep->lock.lease.lease_key, SMB2_LEASE_KEY_SIZE);
                                pdu = smb2_cmd_lease_break_reply_async(smb2, &rep_lease, oplock_break_ack_cb, cb_data);
                                break;
                        case SMB2_BREAK_TYPE_LEASE_RESPONSE:
                                break;
                        default:
                                smb2_set_error(smb2, "Bad oplock/lease break request %s",
                                                smb2_get_error(smb2));
                                return;
                }
                if (pdu != NULL) {
                        smb2_queue_pdu(smb2, pdu);
                }
        }
}

int
smb2_decode_filenotifychangeinformation(
    struct smb2_context *smb2,
    struct smb2_file_notify_change_information *fnc,
    struct smb2_iovec *vec,
    uint32_t next_entry_offset)
{
        uint32_t name_len, tmp;

        for (;;) {
                /* 12 byte fixed part, then FileNameLength bytes of name,
                 * all inside the output buffer; no uint32 wrap */
                if (next_entry_offset > vec->len ||
                    vec->len - next_entry_offset < 12) {
                        smb2_set_error(smb2, "Truncated notify entry");
                        return -1;
                }
                smb2_get_uint32(vec, next_entry_offset+4, &fnc->action);
                smb2_get_uint32(vec, next_entry_offset+8, &name_len);
                if ((name_len & 1) ||
                    name_len > vec->len - next_entry_offset - 12) {
                        smb2_set_error(smb2, "FileNameLength %u runs past "
                                       "the notify buffer", name_len);
                        return -1;
                }
                fnc->name = smb2_utf16_to_utf8((uint16_t *)(void *)&vec->buf[next_entry_offset+12], name_len / 2);

                smb2_get_uint32(vec, next_entry_offset, &tmp);
                /* each entry must move strictly forward past its own
                 * fixed part, so the walk always terminates */
                if (tmp == 0) {
                        return 0;
                }
                if (tmp < 12 || tmp > vec->len - next_entry_offset ||
                    name_len > tmp - 12) {
                        smb2_set_error(smb2, "Invalid notify entry offset");
                        return -1;
                }
                next_entry_offset += tmp;
                fnc->next = calloc(1, sizeof(struct smb2_file_notify_change_information));
                if (fnc->next == NULL) {
                        return -1;
                }
                fnc = fnc->next;
        }
}

void
free_smb2_file_notify_change_information(struct smb2_context *smb2, struct smb2_file_notify_change_information *fnc)
{
        /* Iterative: a server can chain enough entries to overflow the
         * thread stack with one frame per entry. */
        while (fnc) {
                struct smb2_file_notify_change_information *next = fnc->next;

                free(discard_const(fnc->name));
                free(fnc);
                fnc = next;
        }
}

struct notify_change_cb_data {
        smb2_command_cb cb;
        void *cb_data;
        struct smb2fh *fh;
        uint32_t tree_id;
        uint32_t filter;
        uint16_t flags;
        int loop;
        int owns_fh;
};

static int submit_notify(struct smb2_context *, struct notify_change_cb_data *);

static int
queue_change_notify(struct smb2_context *smb2, struct smb2_pdu *pdu, uint32_t tree_id)
{
        smb2_set_tree_id_for_pdu(smb2, pdu, tree_id);
        smb2_queue_pdu(smb2, pdu);
        return smb2->queue_rejected ? -EIO : 0;
}

static void
notify_close_cb(struct smb2_context *smb2 _U_, int status _U_,
                void *command_data _U_, void *private_data _U_)
{
}

static void
finish_notify(struct smb2_context *smb2, struct notify_change_cb_data *watch, int shutdown)
{
        if (watch->owns_fh && watch->fh &&
            (shutdown || smb2_close_async(smb2, watch->fh, notify_close_cb, NULL) < 0)) {
                free_smb2fh(smb2, watch->fh);
        }
        free(watch);
}

static void
notify_change_cb(struct smb2_context *smb2, int status, void *command_data, void *private_data)
{
        struct notify_change_cb_data *watch = private_data;
        struct smb2_change_notify_reply *rep = command_data;
        struct smb2_file_notify_change_information *changes = NULL;
        int rc = 0;

        if (status == SMB2_STATUS_PENDING) {
                return;
        }
        if ((uint32_t)status == SMB2_STATUS_NOTIFY_ENUM_DIR ||
            (uint32_t)status == SMB2_STATUS_NOTIFY_CLEANUP) {
                rc = status;
        } else if (status) {
                smb2_set_nterror(smb2, status, "Change notify failed: %s", nterror_to_str(status));
                rc = -nterror_to_errno(status);
                if (!rc) {
                        rc = -EIO;
                }
        } else if (!rep) {
                rc = -EIO;
        } else {
                struct smb2_iovec vec = {rep->output, rep->output_buffer_length, NULL};
                changes = calloc(1, sizeof(*changes));
                if (!changes) {
                        rc = -ENOMEM;
                } else if (vec.len && smb2_decode_filenotifychangeinformation(smb2, changes, &vec, 0)) {
                        free_smb2_file_notify_change_information(smb2, changes);
                        changes = NULL;
                        rc = -EIO;
                }
        }
        if (watch->cb) {
                watch->cb(smb2, rc, changes, watch->cb_data);
        } else {
                free_smb2_file_notify_change_information(smb2, changes);
        }
        if (!rc && watch->loop && !submit_notify(smb2, watch)) {
                return;
        }
        finish_notify(smb2, watch, (uint32_t)status == SMB2_STATUS_SHUTDOWN);
}

static int
submit_notify(struct smb2_context *smb2, struct notify_change_cb_data *watch)
{
        struct smb2_change_notify_request req = {0};
        struct smb2_pdu *pdu;

        req.flags = watch->flags;
        req.output_buffer_length = DEFAULT_OUTPUT_BUFFER_LENGTH;
        memcpy(req.file_id, watch->fh->file_id, SMB2_FD_SIZE);
        req.completion_filter = watch->filter;
        pdu = smb2_cmd_change_notify_async(smb2, &req, notify_change_cb, watch);
        if (!pdu) {
                return -ENOMEM;
        }
        return queue_change_notify(smb2, pdu, watch->tree_id);
}

static void
notify_open_cb(struct smb2_context *smb2, int status, void *fh, void *private_data)
{
        struct notify_change_cb_data *watch = private_data;

        if (!status) {
                watch->fh = fh;
                status = submit_notify(smb2, watch);
                if (!status) {
                        return;
                }
        }
        if (watch->cb) {
                watch->cb(smb2, status, NULL, watch->cb_data);
        }
        finish_notify(smb2, watch, 0);
}

static int
start_notify(struct smb2_context *smb2, const char *path, struct smb2fh *fh, uint16_t flags,
             uint32_t filter, int loop, smb2_command_cb cb, void *cb_data)
{
        struct notify_change_cb_data *watch;
        int rc;

        if (!smb2 || (!path && !fh)) {
                return -EINVAL;
        }
        watch = calloc(1, sizeof(*watch));
        if (!watch) {
                return -ENOMEM;
        }
        watch->cb = cb;
        watch->cb_data = cb_data;
        watch->fh = fh;
        watch->tree_id = fh ? file_handle_tree_id(smb2, fh) : smb2_tree_id(smb2);
        watch->filter = filter;
        watch->flags = flags;
        watch->loop = loop;
        watch->owns_fh = !fh;
        rc = fh ? submit_notify(smb2, watch) :
                  smb2_open_async(smb2, path, SMB2_O_DIRECTORY, notify_open_cb, watch);
        if (rc < 0) {
                free(watch);
        }
        return rc;
}

int smb2_notify_change_filehandle_async(struct smb2_context *smb2, struct smb2fh *fh, uint16_t flags,
                                        uint32_t filter, int loop, smb2_command_cb cb, void *cb_data)
{
        return start_notify(smb2, NULL, fh, flags, filter, loop, cb, cb_data);
}

int smb2_notify_change_async(struct smb2_context *smb2, const char *path, uint16_t flags,
                             uint32_t filter, int loop, smb2_command_cb cb, void *cb_data)
{
        return start_notify(smb2, path, NULL, flags, filter, loop, cb, cb_data);
}

/*************************** server handlers *************************************************************/
static void
smb2_logoff_request_cb(struct smb2_server *server, struct smb2_context *smb2, void *command_data, void *cb_data)
{
        struct smb2_pdu *pdu = NULL;
        struct smb2_error_reply err;
        int ret = -EINVAL;

        if (server->handlers && server->handlers->logoff_cmd) {
                ret = server->handlers->logoff_cmd(server, smb2);
        }
        if (!ret) {
                pdu = smb2_cmd_logoff_reply_async(smb2, NULL, cb_data);
        }
        else if (ret < 0) {
                memset(&err, 0, sizeof(err));
                pdu = smb2_cmd_error_reply_async(smb2,
                                &err, SMB2_LOGOFF, SMB2_STATUS_NOT_IMPLEMENTED, NULL, cb_data);
        }
        if (pdu != NULL) {
                smb2_set_pdu_message_id(smb2, pdu, smb2->message_id);
                smb2_queue_pdu(smb2, pdu);
        }
}

static void
smb2_tree_connect_request_cb(struct smb2_server *server, struct smb2_context *smb2, void *command_data, void *cb_data)
{
        struct smb2_tree_connect_request *req = command_data;
        struct smb2_tree_connect_reply rep;
        struct smb2_error_reply err;
        struct smb2_pdu *pdu = NULL;
        int ret = -1;

        memset(&rep, 0, sizeof(rep));
        if (server->handlers && server->handlers->tree_connect_cmd) {
                ret = server->handlers->tree_connect_cmd(server, smb2, req, &rep);
        }
        if (!ret) {
                pdu = smb2_cmd_tree_connect_reply_async(smb2, &rep, 0, NULL, cb_data);
        }
        else if (ret < 0) {
                memset(&err, 0, sizeof(err));
                pdu = smb2_cmd_error_reply_async(smb2,
                                &err, SMB2_TREE_CONNECT, SMB2_STATUS_NOT_IMPLEMENTED, NULL, cb_data);
        }
        if (pdu != NULL) {
                smb2_set_pdu_message_id(smb2, pdu, smb2->message_id);
                smb2_queue_pdu(smb2, pdu);
        }
}

static void
smb2_tree_disconnect_request_cb(struct smb2_server *server, struct smb2_context *smb2, void *command_data, void *cb_data)
{
        struct smb2_pdu *pdu = NULL;
        struct smb2_error_reply err;
        uint32_t tree_id = smb2->hdr.sync.tree_id;
        int ret = -1;

        if (server->handlers && server->handlers->tree_disconnect_cmd) {
                ret = server->handlers->tree_disconnect_cmd(server, smb2, smb2_tree_id(smb2));
        }
        if (!ret) {
                pdu = smb2_cmd_tree_disconnect_reply_async(smb2, NULL, cb_data);
        }
        else if (ret < 0) {
                memset(&err, 0, sizeof(err));
                pdu = smb2_cmd_error_reply_async(smb2,
                                &err, SMB2_TREE_DISCONNECT, SMB2_STATUS_NOT_IMPLEMENTED, NULL, cb_data);
        }
        if (pdu != NULL) {
                smb2_set_pdu_message_id(smb2, pdu, smb2->message_id);
                smb2_queue_pdu(smb2, pdu);
        }

        smb2_disconnect_tree_id(smb2, tree_id);
}

static void
smb2_create_request_cb(struct smb2_server *server, struct smb2_context *smb2, void *command_data, void *cb_data)
{
        struct smb2_create_request *req = command_data;
        struct smb2_create_reply rep;
        struct smb2_error_reply err;
        struct smb2_pdu *pdu = NULL;
        int ret = -1;

        memset(&rep, 0, sizeof(rep));
        if (server->handlers && server->handlers->create_cmd) {
                ret = server->handlers->create_cmd(server, smb2, req, &rep);
        }
        if (!ret) {
                pdu = smb2_cmd_create_reply_async(smb2, &rep, NULL, cb_data);
        }
        else if (ret < 0) {
                memset(&err, 0, sizeof(err));
                pdu = smb2_cmd_error_reply_async(smb2,
                                &err, SMB2_CREATE, SMB2_STATUS_NOT_IMPLEMENTED, NULL, cb_data);
        }
        if (pdu) {
                smb2_set_pdu_message_id(smb2, pdu, smb2->message_id);
                smb2_queue_pdu(smb2, pdu);
        }
}

static void
smb2_close_request_cb(struct smb2_server *server, struct smb2_context *smb2, void *command_data, void *cb_data)
{
        struct smb2_close_request *req = command_data;
        struct smb2_close_reply rep;
        struct smb2_error_reply err;
        struct smb2_pdu *pdu = NULL;
        int ret = -1;

        memset(&rep, 0, sizeof(rep));
        if (server->handlers && server->handlers->close_cmd) {
                ret = server->handlers->close_cmd(server, smb2, req, &rep);
        }
        if (!ret) {
                pdu = smb2_cmd_close_reply_async(smb2, &rep, NULL, cb_data);
        }
        else if (ret < 0) {
                memset(&err, 0, sizeof(err));
                pdu = smb2_cmd_error_reply_async(smb2,
                                &err, SMB2_CLOSE, SMB2_STATUS_NOT_IMPLEMENTED, NULL, cb_data);
        }
        if (pdu != NULL) {
                smb2_set_pdu_message_id(smb2, pdu, smb2->message_id);
                smb2_queue_pdu(smb2, pdu);
        }
}

static void
smb2_flush_request_cb(struct smb2_server *server, struct smb2_context *smb2, void *command_data, void *cb_data)
{
        struct smb2_flush_request *req = command_data;
        struct smb2_error_reply err;
        struct smb2_pdu *pdu = NULL;
        int ret = -1;

        if (server->handlers && server->handlers->flush_cmd) {
                ret = server->handlers->flush_cmd(server, smb2, req);
        }
        if (!ret) {
                pdu = smb2_cmd_flush_reply_async(smb2, NULL, cb_data);
        }
        else if (ret < 0) {
                memset(&err, 0, sizeof(err));
                pdu = smb2_cmd_error_reply_async(smb2,
                                &err, SMB2_FLUSH, SMB2_STATUS_NOT_IMPLEMENTED, NULL, cb_data);
        }
        if (pdu != NULL) {
                smb2_set_pdu_message_id(smb2, pdu, smb2->message_id);
                smb2_queue_pdu(smb2, pdu);
        }
}

static void
smb2_read_request_cb(struct smb2_server *server, struct smb2_context *smb2, void *command_data, void *cb_data)
{
        struct smb2_read_request *req = command_data;
        struct smb2_read_reply rep;
        struct smb2_error_reply err;
        struct smb2_pdu *pdu = NULL;
        int ret = -1;

        memset(&rep, 0, sizeof(rep));
        if (server->handlers && server->handlers->read_cmd) {
                ret = server->handlers->read_cmd(server, smb2, req, &rep);
        }
        if (!ret) {
                pdu = smb2_cmd_read_reply_async(smb2, &rep, NULL, cb_data);
        }
        else if (ret < 0) {
                memset(&err, 0, sizeof(err));
                pdu = smb2_cmd_error_reply_async(smb2,
                                &err, SMB2_READ, SMB2_STATUS_NOT_IMPLEMENTED, NULL, cb_data);
        }
        if (pdu != NULL) {
                smb2_set_pdu_message_id(smb2, pdu, smb2->message_id);
                smb2_queue_pdu(smb2, pdu);
        }
}

static void
smb2_write_request_cb(struct smb2_server *server, struct smb2_context *smb2, void *command_data, void *cb_data)
{
        struct smb2_write_request *req = command_data;
        struct smb2_write_reply rep;
        struct smb2_error_reply err;
        struct smb2_pdu *pdu = NULL;
        int ret = -1;

        memset(&rep, 0, sizeof(rep));
        if (server->handlers && server->handlers->write_cmd) {
                ret = server->handlers->write_cmd(server, smb2, req, &rep);
        }
        if (!ret) {
                pdu = smb2_cmd_write_reply_async(smb2, &rep, NULL, cb_data);
        }
        else if (ret < 0) {
                memset(&err, 0, sizeof(err));
                pdu = smb2_cmd_error_reply_async(smb2,
                                &err, SMB2_WRITE, SMB2_STATUS_NOT_IMPLEMENTED, NULL, cb_data);
        }
        if (pdu != NULL) {
                smb2_set_pdu_message_id(smb2, pdu, smb2->message_id);
                smb2_queue_pdu(smb2, pdu);
        }
}

static void
smb2_oplock_break_request_cb(struct smb2_server *server, struct smb2_context *smb2, void *command_data, void *cb_data)
{
        struct smb2_oplock_or_lease_break_request *req = command_data;
        struct smb2_oplock_break_reply rep_oplock;
        struct smb2_lease_break_reply rep_lease;
        struct smb2_error_reply err;
        struct smb2_pdu *pdu = NULL;
        int ret = -1;

        if (req->struct_size == SMB2_OPLOCK_BREAK_NOTIFICATION_SIZE) {
                if (server->handlers && server->handlers->oplock_break_cmd) {
                        ret = server->handlers->oplock_break_cmd(server, smb2,
                                       &req->lock.oplock);
                        if (!ret) {
                                memset(&rep_oplock, 0, sizeof(rep_oplock));
                                rep_oplock.oplock_level = req->lock.oplock.oplock_level;
                                memcpy(rep_oplock.file_id, req->lock.oplock.file_id,
                                       SMB2_FD_SIZE);
                                pdu = smb2_cmd_oplock_break_reply_async(smb2,
                                        &rep_oplock, NULL, cb_data);
                        }
                }
        }
        else if ((req->struct_size == SMB2_LEASE_BREAK_NOTIFICATION_SIZE) ||
                        (req->struct_size == SMB2_LEASE_BREAK_REPLY_SIZE)) {
                if (server->handlers && server->handlers->lease_break_cmd) {
                        ret = server->handlers->lease_break_cmd(server, smb2,
                                       &req->lock.lease);
                        if (!ret) {
                                memset(&rep_lease, 0, sizeof(rep_lease));
                                rep_lease.lease_state = req->lock.lease.lease_state;
                                memcpy(rep_lease.lease_key, req->lock.lease.lease_key,
                                       SMB2_LEASE_KEY_SIZE);
                                pdu = smb2_cmd_lease_break_reply_async(smb2,
                                        &rep_lease, NULL, cb_data);
                        }
                }
        }
        if(ret < 0) {
                memset(&err, 0, sizeof(err));
                pdu = smb2_cmd_error_reply_async(smb2,
                                &err, SMB2_OPLOCK_BREAK, SMB2_STATUS_NOT_IMPLEMENTED, NULL, cb_data);
        }
        if (pdu != NULL) {
                smb2_set_pdu_message_id(smb2, pdu, smb2->message_id);
                smb2_queue_pdu(smb2, pdu);
        }
}

static void
smb2_lock_request_cb(struct smb2_server *server, struct smb2_context *smb2, void *command_data, void *cb_data)
{
        struct smb2_lock_request *req = command_data;
        struct smb2_error_reply err;
        struct smb2_pdu *pdu = NULL;
        int ret = -1;

        if (server->handlers && server->handlers->lock_cmd) {
                ret = server->handlers->lock_cmd(server, smb2, req);
        }
        if (!ret) {
                pdu = smb2_cmd_lock_reply_async(smb2, NULL, cb_data);
        }
        else if(ret < 0) {
                memset(&err, 0, sizeof(err));
                pdu = smb2_cmd_error_reply_async(smb2,
                                &err, SMB2_LOCK, SMB2_STATUS_NOT_IMPLEMENTED, NULL, cb_data);
        }
        if (pdu != NULL) {
                smb2_set_pdu_message_id(smb2, pdu, smb2->message_id);
                smb2_queue_pdu(smb2, pdu);
        }
}

static void
smb2_ioctl_request_cb(struct smb2_server *server, struct smb2_context *smb2, void *command_data, void *cb_data)
{
        struct smb2_ioctl_request *req = command_data;
        struct smb2_ioctl_reply rep;
        struct smb2_error_reply err;
        struct smb2_pdu *pdu = NULL;
        struct smb2_ioctl_validate_negotiate_info out_info;
        int ret = -1;

        memset(&rep, 0, sizeof(rep));
        rep.ctl_code = req->ctl_code;
        memcpy(rep.file_id, req->file_id, SMB2_FD_SIZE);

        if (req->ctl_code == SMB2_FSCTL_VALIDATE_NEGOTIATE_INFO) {
                /* this one only needs local handling ever */
                /* in_info = (struct smb2_ioctl_validate_negotiate_info *)req->input; */
                out_info.capabilities = smb2->capabilities;
                out_info.security_mode = smb2->security_mode;
                memcpy(out_info.guid, server->guid, 16);
                out_info.dialect = smb2->dialect;
                rep.output = (uint8_t*)&out_info;
                rep.output_count = sizeof(out_info);
                pdu = smb2_cmd_ioctl_reply_async(smb2, &rep, NULL, cb_data);
                if (pdu != NULL) {
                        pdu->must_sign = 1;
                }
        }
        else {
                if (server->handlers && server->handlers->ioctl_cmd) {
                        ret = server->handlers->ioctl_cmd(server, smb2, req, &rep);
                }
                if (!ret) {
                        pdu = smb2_cmd_ioctl_reply_async(smb2, &rep, NULL, cb_data);
                }
                else if (ret < 0) {
                        memset(&err, 0, sizeof(err));
                        pdu = smb2_cmd_error_reply_async(smb2,
                                        &err, SMB2_IOCTL, SMB2_STATUS_NOT_IMPLEMENTED, NULL, cb_data);
                }
        }
        if (pdu != NULL) {
                smb2_set_pdu_message_id(smb2, pdu, smb2->message_id);
                smb2_queue_pdu(smb2, pdu);
        }
}

static void
smb2_cancel_request_cb(struct smb2_server *server, struct smb2_context *smb2, void *command_data, void *cb_data)
{
        if (server->handlers && server->handlers->cancel_cmd) {
                server->handlers->cancel_cmd(server, smb2);
        }
        /*
         * A CANCEL never gets a reply (MS-SMB2 3.3.5.16), so nothing
         * would ever take it off the wait queue. It also carries the
         * message id of the request it cancels: an error reply here
         * would be correlated with, and complete, that request instead.
         */
        smb2_free_pdu(smb2, smb2->pdu);
        smb2->pdu = NULL;
}

static void
smb2_echo_request_cb(struct smb2_server *server, struct smb2_context *smb2, void *command_data, void *cb_data)
{
        struct smb2_error_reply err;
        struct smb2_pdu *pdu = NULL;
        int ret = -1;

        if (server->handlers && server->handlers->echo_cmd) {
                ret = server->handlers->echo_cmd(server, smb2);
        }
        if (!ret) {
                pdu = smb2_cmd_echo_reply_async(smb2, NULL, cb_data);
        }
        else if (ret < 0) {
                memset(&err, 0, sizeof(err));
                pdu = smb2_cmd_error_reply_async(smb2,
                                &err, SMB2_ECHO, SMB2_STATUS_NOT_IMPLEMENTED, NULL, cb_data);
        }
        if (pdu != NULL) {
                if (smb2->hdr.session_id == 0) {
                        /* sent outside the session: so is the reply */
                        pdu->header.session_id = 0;
                        pdu->never_sign = 1;
                        if (smb2->enc == NULL) {
                                pdu->seal = 0;
                        }
                }
                smb2_set_pdu_message_id(smb2, pdu, smb2->message_id);
                smb2_queue_pdu(smb2, pdu);
        }
}

static void
smb2_query_directory_request_cb(struct smb2_server *server, struct smb2_context *smb2, void *command_data, void *cb_data)
{
        struct smb2_query_directory_request *req = command_data;
        struct smb2_query_directory_reply rep;
        struct smb2_error_reply err;
        struct smb2_pdu *pdu = NULL;
        int ret = -1;

        memset(&rep, 0, sizeof(rep));
        memset(&err, 0, sizeof(err));

        if (server->handlers && server->handlers->query_directory_cmd) {
                ret = server->handlers->query_directory_cmd(server, smb2, req, &rep);
        }
        if (ret < 0) {
                pdu = smb2_cmd_error_reply_async(smb2,
                                &err, SMB2_QUERY_DIRECTORY, SMB2_STATUS_NOT_IMPLEMENTED, NULL, cb_data);
        }
        else if (!ret) {
                if (rep.output_buffer_length == 0) {
                        pdu = smb2_cmd_error_reply_async(smb2,
                                        &err, SMB2_QUERY_DIRECTORY, SMB2_STATUS_NO_MORE_FILES, NULL, cb_data);
                }
                else if (rep.output_buffer_length == (uint32_t)-1) {
                        pdu = smb2_cmd_error_reply_async(smb2,
                                        &err, SMB2_QUERY_DIRECTORY, SMB2_STATUS_NOT_SUPPORTED, NULL, cb_data);
                }
                else {
                        pdu = smb2_cmd_query_directory_reply_async(smb2, req, &rep, NULL, cb_data);
                }
        }
        if (pdu != NULL) {
                smb2_set_pdu_message_id(smb2, pdu, smb2->message_id);
                smb2_queue_pdu(smb2, pdu);
        }
}

static void
smb2_change_notify_request_cb(struct smb2_server *server, struct smb2_context *smb2, void *command_data, void *cb_data)
{
        struct smb2_change_notify_request *req = command_data;
        struct smb2_change_notify_reply rep;
        struct smb2_error_reply err;
        struct smb2_pdu *pdu = NULL;
        int ret = -1;

        memset(&rep, 0, sizeof(rep));
        memset(&err, 0, sizeof(err));

        if (server->handlers && server->handlers->change_notify_cmd) {
                ret = server->handlers->change_notify_cmd(server, smb2, req, &rep);
        }
        if (ret < 0) {
                pdu = smb2_cmd_error_reply_async(smb2,
                                &err, SMB2_CHANGE_NOTIFY, SMB2_STATUS_NOT_IMPLEMENTED, NULL, cb_data);
        }
        else if (!ret) {
                pdu = smb2_cmd_change_notify_reply_async(smb2, &rep, NULL, cb_data);
        }
        if (pdu != NULL) {
                smb2_set_pdu_message_id(smb2, pdu, smb2->message_id);
                smb2_queue_pdu(smb2, pdu);
        }
}

static void
smb2_query_info_request_cb(struct smb2_server *server, struct smb2_context *smb2, void *command_data, void *cb_data)
{
        struct smb2_query_info_request *req = command_data;
        struct smb2_query_info_reply rep;
        struct smb2_error_reply err;
        struct smb2_pdu *pdu = NULL;
        int ret = -1;

        memset(&rep, 0, sizeof(rep));
        memset(&err, 0, sizeof(err));

        if (server->handlers && server->handlers->query_info_cmd) {
                ret = server->handlers->query_info_cmd(server, smb2, req, &rep);
        }
        if (ret < 0) {
                pdu = smb2_cmd_error_reply_async(smb2,
                                &err, SMB2_QUERY_INFO, SMB2_STATUS_NOT_IMPLEMENTED, NULL, cb_data);
        }
        else if (!ret) {
                if (rep.output_buffer_length == 0) {
                        pdu = smb2_cmd_error_reply_async(smb2,
                                        &err, SMB2_QUERY_INFO, SMB2_STATUS_NOT_SUPPORTED, NULL, cb_data);
                }
                else if (rep.output_buffer_length == (uint32_t)-1) {
                        pdu = smb2_cmd_error_reply_async(smb2,
                                        &err, SMB2_QUERY_INFO, SMB2_STATUS_INVALID_INFO_CLASS, NULL, cb_data);
                }
                else {
                        pdu = smb2_cmd_query_info_reply_async(smb2, req, &rep, NULL, cb_data);
                }
        }
        if (pdu != NULL) {
                smb2_set_pdu_message_id(smb2, pdu, smb2->message_id);
                smb2_queue_pdu(smb2, pdu);
        }
}

static void
smb2_set_info_request_cb(struct smb2_server *server, struct smb2_context *smb2, void *command_data, void *cb_data)
{
        struct smb2_set_info_request *req = command_data;
        struct smb2_error_reply err;
        struct smb2_pdu *pdu = NULL;
        int ret = -1;

        memset(&err, 0, sizeof(err));

        if (server->handlers && server->handlers->set_info_cmd) {
                ret = server->handlers->set_info_cmd(server, smb2, req);
        }
        if (ret < 0) {
                pdu = smb2_cmd_error_reply_async(smb2,
                                &err, SMB2_SET_INFO, SMB2_STATUS_NOT_IMPLEMENTED, NULL, cb_data);
        }
        else if (!ret) {
                pdu = smb2_cmd_set_info_reply_async(smb2, req, NULL, cb_data);
        }
        if (pdu != NULL) {
                smb2_set_pdu_message_id(smb2, pdu, smb2->message_id);
                smb2_queue_pdu(smb2, pdu);
        }
}

static void
smb2_session_setup_request_cb(struct smb2_context *smb2, int status, void *command_data, void *cb_data);

/*
 * A request for a session this connection no longer has, or never had: it
 * is not executed, and it gets an unsigned STATUS_USER_SESSION_DELETED so
 * its client logs that session on again. A CANCEL has no reply.
 */
static void
smb2_server_reply_session_deleted(struct smb2_context *smb2, void *cb_data)
{
        struct smb2_error_reply err;
        struct smb2_pdu *pdu;

        if (smb2->pdu->header.command == SMB2_CANCEL) {
                smb2_free_pdu(smb2, smb2->pdu);
                smb2->pdu = NULL;
                return;
        }
        memset(&err, 0, sizeof(err));
        pdu = smb2_cmd_error_reply_async(smb2, &err, smb2->pdu->header.command,
                                         SMB2_STATUS_USER_SESSION_DELETED, NULL, cb_data);
        if (pdu != NULL) {
                pdu->header.session_id = smb2->hdr.session_id;
                pdu->never_sign = 1;
                smb2_set_pdu_message_id(smb2, pdu, smb2->message_id);
                smb2_queue_pdu(smb2, pdu);
        }
}

/*
 * The server keeps one session per connection. A new session on a
 * connection that has one (Windows does that for every logon session on
 * the client) retires the old one: the application is told as for a
 * LOGOFF, the old session's keys and authentication are dropped, and its
 * requests get STATUS_USER_SESSION_DELETED from then on, so its client
 * logs it on again, retiring the other in turn. Fine for one user at a
 * time; real support for several sessions on a connection needs a table
 * of them, each with its own keys, swapped in by the request's SessionId.
 *
 * The old session goes when the new session setup starts, not when it
 * succeeds: a login that then fails (Windows tries anonymous ones) still
 * ends the session in use, and with it any transfer in progress, since
 * there are no durable handles. Two logon sessions on the client using
 * the server at once (the user's and SYSTEM's, say, more likely on a
 * domain member) keep retiring each other. Keeping the old session until
 * the new one has authenticated would fix the first.
 */
static void
smb2_server_retire_session(struct smb2_server *server, struct smb2_context *smb2,
                           struct connect_data *c_data)
{
        if (server->handlers && server->handlers->logoff_cmd) {
                server->handlers->logoff_cmd(server, smb2);
        }
        if (c_data->auth_data) {
                if (smb2->sec == SMB2_SEC_NTLMSSP) {
                        ntlmssp_destroy_context(c_data->auth_data);
                }
#ifdef HAVE_LIBKRB5
                else {
                        krb5_free_auth_data(c_data->auth_data);
                }
#endif
                c_data->auth_data = NULL;
        }
        free(c_data->mech_types);
        c_data->mech_types = NULL;
        c_data->mech_types_len = 0;
        c_data->ntlm_counter_proposed = 0;
        c_data->session_setup_legs = 0;
        free(smb2->session_key);
        smb2->session_key = NULL;
        smb2->session_key_size = 0;
        memset(smb2->signing_key, 0, SMB2_KEY_SIZE);
        memset(smb2->application_key, 0, SMB2_KEY_SIZE);
        memset(smb2->serverin_key, 0, sizeof(smb2->serverin_key));
        memset(smb2->serverout_key, 0, sizeof(smb2->serverout_key));
        smb2->enc_keys_ready = 0;
        /* as negotiated: a guest or anonymous session turned it off */
        smb2->sign = !!(smb2->security_mode & SMB2_NEGOTIATE_SIGNING_REQUIRED);
        smb2->is_anonymous = 0;
        smb2->is_guest = 0;
        smb2->session_id = 0;
        memcpy(smb2->preauthhash, smb2->negotiate_preauthhash, SMB2_PREAUTH_HASH_SIZE);
}

static void
smb2_general_client_request_cb(struct smb2_context *smb2, int status, void *command_data, void *cb_data)
{
        struct connect_data *c_data = cb_data;
        struct smb2_server *server = c_data->server_context;
        enum smb2_command next_cmd = SMB2_TREE_CONNECT;
        smb2_command_cb next_cb = smb2_general_client_request_cb;

        if (!smb2->pdu) {
                smb2_set_error(smb2, "No pdu for general client request");
                smb2_close_context(smb2);
                return;
        }
        if (status == SMB2_STATUS_CANCELLED || status == SMB2_STATUS_SHUTDOWN) {
                return;
        }
        /* MS-SMB2 3.3.5.3: only the first request may be a negotiate */
        if (smb2->hdr.command == SMB1_NEGOTIATE) {
                smb2_set_error(smb2, "SMB1 negotiate after the session setup");
                smb2_close_context(smb2);
                return;
        }

        if (smb2->hdr.session_id != smb2->session_id &&
            !(smb2->pdu->header.command == SMB2_SESSION_SETUP && smb2->hdr.session_id == 0) &&
            !(smb2->pdu->header.command == SMB2_ECHO && smb2->hdr.session_id == 0)) {
                /* a request for a retired session, or one that never was */
                smb2_server_reply_session_deleted(smb2, cb_data);
        } else switch (smb2->pdu->header.command) {
        case SMB2_SESSION_SETUP: {
                if (smb2->hdr.session_id == 0) {
                        /* a new session: it takes the place of the current one */
                        smb2_server_retire_session(server, smb2, c_data);
                        smb2_session_setup_request_cb(smb2, status, command_data, cb_data);
                        /* session setup cb allocs next_pdu itself */
                        next_cb = NULL;
                        break;
                }
                /* A re-authentication of the current session: it would keep its id, which this
                 * server's session setup cannot do yet. Refuse it; the session goes on. */
                struct smb2_error_reply err;
                struct smb2_pdu *pdu;

                memset(&err, 0, sizeof(err));
                pdu = smb2_cmd_error_reply_async(smb2, &err, SMB2_SESSION_SETUP,
                                                 SMB2_STATUS_REQUEST_NOT_ACCEPTED, NULL, cb_data);
                if (pdu != NULL) {
                        /* the request's session id (0 for a new session), not the existing
                         * session's: a client finds the reply's session by it, and an error
                         * reply to a session setup is not signed */
                        pdu->header.session_id = smb2->hdr.session_id;
                        smb2_set_pdu_message_id(smb2, pdu, smb2->message_id);
                        smb2_queue_pdu(smb2, pdu);
                }
                break;
        }
        case SMB2_LOGOFF:
                smb2_logoff_request_cb(server, smb2, command_data, cb_data);
                /* prep for a new session setup req */
                next_cmd = SMB2_SESSION_SETUP;
                next_cb = smb2_session_setup_request_cb;
                break;
        case SMB2_TREE_CONNECT:
                smb2_tree_connect_request_cb(server, smb2, command_data, cb_data);
                break;
        case SMB2_TREE_DISCONNECT:
                smb2_tree_disconnect_request_cb(server, smb2, command_data, cb_data);
                break;
        case SMB2_CREATE:
                smb2_create_request_cb(server, smb2, command_data, cb_data);
                break;
        case SMB2_CLOSE:
                smb2_close_request_cb(server, smb2, command_data, cb_data);
                break;
        case SMB2_FLUSH:
                smb2_flush_request_cb(server, smb2, command_data, cb_data);
                break;
        case SMB2_READ:
                smb2_read_request_cb(server, smb2, command_data, cb_data);
                break;
        case SMB2_WRITE:
                smb2_write_request_cb(server, smb2, command_data, cb_data);
                break;
        case SMB2_OPLOCK_BREAK:
                smb2_oplock_break_request_cb(server, smb2, command_data, cb_data);
                break;
        case SMB2_LOCK:
                smb2_lock_request_cb(server, smb2, command_data, cb_data);
                break;
        case SMB2_IOCTL:
                smb2_ioctl_request_cb(server, smb2, command_data, cb_data);
                break;
        case SMB2_CANCEL:
                smb2_cancel_request_cb(server, smb2, command_data, cb_data);
                break;
        case SMB2_ECHO:
                smb2_echo_request_cb(server, smb2, command_data, cb_data);
                break;
        case SMB2_QUERY_DIRECTORY:
                smb2_query_directory_request_cb(server, smb2, command_data, cb_data);
                break;
        case SMB2_CHANGE_NOTIFY:
                smb2_change_notify_request_cb(server, smb2, command_data, cb_data);
                break;
        case SMB2_QUERY_INFO:
                smb2_query_info_request_cb(server, smb2, command_data, cb_data);
                break;
        case SMB2_SET_INFO:
                smb2_set_info_request_cb(server, smb2, command_data, cb_data);
                break;
        default:
                smb2_set_error(smb2, "Client request %d not implemented  %s",
                               smb2->pdu->header.command, smb2_get_error(smb2));
                break;
        }

        if (next_cb) {
                /* alloc a pdu for next request. note that we dont really expect a tree connect, its just to
                 * allow pdu reading to know to allow for any command above negotiate and session-setup
                 */
                smb2->next_pdu = smb2_allocate_pdu(smb2, next_cmd, next_cb, cb_data);
                if (!smb2->next_pdu) {
                        smb2_set_error(smb2, "can not alloc pdu for authorization session setup request");
                        smb2_close_context(smb2);
                }
        }
}

static void
smb2_session_setup_request_cb(struct smb2_context *smb2, int status, void *command_data, void *cb_data)
{
        struct connect_data *c_data = cb_data;
        struct smb2_server *server = c_data->server_context;
        struct smb2_session_setup_request *req = command_data;
        struct smb2_session_setup_reply rep;
        struct smb2_pdu *pdu;
        struct smb2_error_reply err;
        uint32_t message_type;
        int more_processing_needed = 0;
        uint8_t *response_token;
        int response_length;
        int is_spnego_wrapped;
        int have_valid_session_key = 1;
        int ret;

        if (status) {
                return;
        }
        /* After a negotiate, whatever comes next lands here: a CANCEL has no payload (req is NULL) and
         * any other command's payload is not a session setup request. Neither can be answered before
         * a session exists; a client that sends one is dropped. */
        if (req == NULL || smb2->hdr.command != SMB2_SESSION_SETUP) {
                if (smb2->hdr.session_id != 0 && smb2->hdr.session_id != smb2->session_id) {
                        /* the session a new one is replacing: answer it, and wait on for the next leg */
                        smb2_server_reply_session_deleted(smb2, cb_data);
                        smb2->next_pdu = smb2_allocate_pdu(smb2, SMB2_SESSION_SETUP,
                                                           smb2_session_setup_request_cb, cb_data);
                        if (!smb2->next_pdu) {
                                smb2_close_context(smb2);
                        }
                        return;
                }
                smb2_set_error(smb2, "request %d before a session setup", smb2->hdr.command);
                smb2_close_context(smb2);
                return;
        }

        /* Every leg can make the server work, NTLMSSP and Kerberos keep
         * state that grows, so a client gets a bounded number of them. */
        if (++c_data->session_setup_legs > SMB2_MAX_SESSION_SETUP_LEGS) {
                smb2_set_error(smb2, "session setup needs more than %d legs",
                               SMB2_MAX_SESSION_SETUP_LEGS);
                smb2_close_context(smb2);
                return;
        }

        rep.security_buffer_length = 0;
        rep.security_buffer_offset = 0;

        rep.session_flags = 0; /* req->flags; */

        smb3_update_preauth_hash(smb2, smb2->in.niov - 1, &smb2->in.iov[1]);
        memset(&err, 0, sizeof(err));

        pdu = NULL;

        if ((smb2->sec == SMB2_SEC_UNDEFINED || smb2->sec == SMB2_SEC_NTLMSSP) &&
            c_data->mech_types == NULL) {
                uint32_t first_mech, mechs;
                const uint8_t *types;
                int types_len, krb5_usable = 0;

                if (smb2_spnego_parse_mech_types(smb2, req->security_buffer,
                                                 req->security_buffer_length,
                                                 &first_mech, &mechs,
                                                 &types, &types_len) == 0) {
                        c_data->mech_types = malloc(types_len);
                        if (c_data->mech_types == NULL) {
                                smb2_set_error(smb2, "Failed to allocate mechTypes");
                                smb2_close_context(smb2);
                                return;
                        }
                        memcpy(c_data->mech_types, types, types_len);
                        c_data->mech_types_len = types_len;
#ifdef HAVE_LIBKRB5
                        krb5_usable = smb2->sec != SMB2_SEC_NTLMSSP;
#endif
                        /*
                         * MIT's SPNEGO handles any list with krb5 in it.
                         * Otherwise, if the preferred mech is one we lack,
                         * choose NTLMSSP and wait for its NEGOTIATE.
                         */
                        if (first_mech != SPNEGO_MECHANISM_NTLMSSP &&
                            (mechs & SPNEGO_MECHANISM_NTLMSSP) &&
                            !(krb5_usable && (mechs & (SPNEGO_MECHANISM_KRB5 |
                                                       SPNEGO_MECHANISM_IAKERB)))) {
                                int len;

                                free(c_data->select_ntlmssp);
                                c_data->select_ntlmssp = NULL;
                                len = smb2_spnego_select_ntlmssp(smb2, &c_data->select_ntlmssp);
                                if (len < 0) {
                                        smb2_close_context(smb2);
                                        return;
                                }
                                smb2->sec = SMB2_SEC_NTLMSSP;
                                c_data->ntlm_counter_proposed = 1;
                                rep.security_buffer = c_data->select_ntlmssp;
                                rep.security_buffer_length = len;
                                if (!smb2->session_id) {
                                        smb2->session_id = server->session_counter++;
                                }
                                smb2->connect_data = c_data;
                                smb2->next_pdu = smb2_allocate_pdu(smb2, SMB2_SESSION_SETUP,
                                               smb2_session_setup_request_cb, cb_data);
                                more_processing_needed = 1;
                                goto reply;
                        }
                }
        }

        if (smb2->sec == SMB2_SEC_UNDEFINED || smb2->sec == SMB2_SEC_NTLMSSP) {
                /* if we haven't set sec type yet, and the blob contains
                 * valid ntlmssp, use our ntlmssp implementation, but supress
                 * error-setting while sniffing. if we are expecting ntlmssp
                 * insist on a valid message
                 * TODO - perhaps use krb5+ntlmssp if configured?
                 */
                if (ntlmssp_get_message_type(smb2,
                                req->security_buffer, req->security_buffer_length,
                                smb2->sec == SMB2_SEC_UNDEFINED,
                                &message_type,
                                &response_token, &response_length,
                                &is_spnego_wrapped) >= 0) {
                        smb2->sec = SMB2_SEC_NTLMSSP;
                } else if (smb2->sec == SMB2_SEC_NTLMSSP) {
                        smb2_set_error(smb2, "Invalid NTLMSSP message");
                        smb2_close_context(smb2);
                        return;
                } else {

#ifdef HAVE_LIBKRB5
                        smb2->sec = SMB2_SEC_KRB5;
#else
                        smb2_set_error(smb2, "No message type in NTLMSSP %s",
                                        smb2_get_error(smb2));
                        smb2_close_context(smb2);
                        return;
#endif
                }
        }

        if (smb2->sec == SMB2_SEC_NTLMSSP) {
                /* set error code in header - more processing required if negotiate req not auth req */
                if (message_type == NEGOTIATE_MESSAGE) {
                        if (c_data->auth_data) {
                                ntlmssp_destroy_context(c_data->auth_data);
                        }
                        c_data->auth_data = ntlmssp_init_context(
                                        "",
                                        "",
                                        "",
                                        server->hostname,
                                        smb2->client_challenge
                                        );
                        if (!c_data->auth_data ||
                            ntlmssp_set_spnego_mech_types(c_data->auth_data,
                                                          c_data->mech_types,
                                                          c_data->mech_types_len,
                                                          c_data->ntlm_counter_proposed) < 0) {
                                smb2_set_error(smb2, "can not init auth data %s", smb2_get_error(smb2));
                                smb2_close_context(smb2);
                                return;
                        }
                        smb2->connect_data = c_data;

                        /* alloc a pdu for next request */
                        smb2->next_pdu = smb2_allocate_pdu(smb2, SMB2_SESSION_SETUP,
                                       smb2_session_setup_request_cb, cb_data);
                        more_processing_needed = 1;
                        if (!smb2->session_id) {
                                smb2->session_id = server->session_counter++;
                        }
                }
                else if (message_type == AUTHENTICATION_MESSAGE) {
                        if (c_data->auth_data == NULL) {
                                smb2_set_error(smb2, "NTLMSSP AUTHENTICATE "
                                               "without a NEGOTIATE first");
                                smb2_close_context(smb2);
                                return;
                        }
                        /* alloc a pdu for next request (not really required to get tree connect) */
                        smb2->next_pdu = smb2_allocate_pdu(smb2, SMB2_TREE_CONNECT,
                                       smb2_general_client_request_cb, cb_data);
                }
                else {
                        smb2_set_error(smb2, "Unexpected ntlmssp msg code %08X", message_type);
                        smb2_close_context(smb2);
                        return;
                }
                if (ntlmssp_generate_blob(server, smb2, 0, c_data->auth_data,
                                          req->security_buffer, req->security_buffer_length,
                                          &rep.security_buffer,
                                          &rep.security_buffer_length) < 0) {
                        smb2_close_context(smb2);
                        return;
                }
                if (message_type == AUTHENTICATION_MESSAGE) {
                        if (!ntlmssp_get_authenticated(c_data->auth_data)) {
                                smb2_set_error(smb2, "Authentication failed: %s", smb2_get_error(smb2));
                                #if 0
                                smb2_close_context(smb2);
                                return;
                                #else
                                pdu = smb2_cmd_error_reply_async(smb2,
                                                &err, SMB2_SESSION_SETUP,
                                                SMB2_STATUS_LOGON_FAILURE, NULL, cb_data);
                                smb2_free_pdu(smb2, smb2->next_pdu);
                                smb2->next_pdu = smb2_allocate_pdu(smb2, SMB2_SESSION_SETUP,
                                               smb2_session_setup_request_cb, cb_data);
                                more_processing_needed = 0;
                                #endif
                        } else if ((rep.session_flags = ntlmssp_get_session_flags(c_data->auth_data))) {
                                /*
                                 * No credentials were checked, so there is
                                 * no key. A client that requires signing
                                 * refuses the unsigned session itself.
                                 */
                                smb2->sign = 0;
                                smb2->is_anonymous = !!(rep.session_flags & SMB2_SESSION_FLAG_IS_NULL);
                                smb2->is_guest = !!(rep.session_flags & SMB2_SESSION_FLAG_IS_GUEST);
                        } else if (ntlmssp_get_session_key(c_data->auth_data,
                                                    &smb2->session_key,
                                                    &smb2->session_key_size) < 0) {
                                have_valid_session_key = 0;
                        }
                }
        }
#ifdef HAVE_LIBKRB5
        else {
                if (!c_data->auth_data) {
                        c_data->auth_data = krb5_init_server_client_cred(server, smb2, NULL);
                        if (!c_data->auth_data) {
                                smb2_set_error(smb2, "can not init auth data %s", smb2_get_error(smb2));
                                smb2_close_context(smb2);
                                return;
                        }
                        smb2->connect_data = c_data;
                        if  (!smb2->session_id) {
                                smb2->session_id = server->session_counter++;
                        }
                }

                if (krb5_session_reply(smb2, c_data->auth_data,
                                         req->security_buffer,
                                         req->security_buffer_length,
                                         &more_processing_needed)) {
                        smb2_close_context(smb2);
                        return;
                }

                /* alloc a pdu for next request */
                if (more_processing_needed) {
                        smb2->next_pdu = smb2_allocate_pdu(smb2, SMB2_SESSION_SETUP,
                                                smb2_session_setup_request_cb, cb_data);
                } else {
                        smb2->next_pdu = smb2_allocate_pdu(smb2, SMB2_TREE_CONNECT,
                                                smb2_general_client_request_cb, cb_data);
                }
                rep.security_buffer_length =
                        krb5_get_output_token_length(c_data->auth_data);
                rep.security_buffer =
                        krb5_get_output_token_buffer(c_data->auth_data);

                if (!more_processing_needed &&
                    !krb5_session_get_session_key(smb2, c_data->auth_data)) {
                        have_valid_session_key = 1;
                }
        }
#endif
reply:
        if (smb2->sign && have_valid_session_key == 0) {
                smb2_close_context(smb2);
                smb2_set_error(smb2, "Signing required by server. Session "
                               "Key is not available %s",
                               smb2_get_error(smb2));
                smb2_close_context(smb2);
                return;
        }

        /*
         * There is no session key until the last leg. Derive the keys
         * even when the session is not signed: some replies are signed
         * regardless, and the application key is needed either way.
         */
        if (!more_processing_needed && have_valid_session_key &&
            smb2->session_key_size) {
                smb2_create_signing_key(smb2);
                if (smb2->dialect >= SMB2_VERSION_0300) {
                        smb2->enc_keys_ready = 1;
                }
        }

        if (!more_processing_needed) {
                c_data->session_setup_legs = 0;
        }

        if (!pdu) {
                pdu = smb2_cmd_session_setup_reply_async(smb2, &rep, NULL, cb_data);
                if (pdu == NULL) {
                        smb2_set_error(smb2, "can not alloc pdu for session setup reply");
                        smb2_close_context(smb2);
                        return;
                }
                if (more_processing_needed) {
                        pdu->header.status = SMB2_STATUS_MORE_PROCESSING_REQUIRED;
                }
                else {
                        /* 3.1.1 always signs the final response of an
                         * authenticated session, so the client can check
                         * the preauth integrity hash (MS-SMB2 3.3.5.5.3) */
                        if (smb2->dialect == SMB2_VERSION_0311 &&
                            smb2->session_key_size &&
                            !(rep.session_flags & (SMB2_SESSION_FLAG_IS_GUEST |
                                                   SMB2_SESSION_FLAG_IS_NULL))) {
                                pdu->must_sign = 1;
                        }
                        if (server->handlers && server->handlers->session_established) {
                                ret = server->handlers->session_established(server, smb2);
                                if (ret) {
                                        smb2_set_error(smb2, "server session start handler failed");
                                        smb2_close_context(smb2);
                                        return;
                                }
                        }
                        else {
                                pdu = smb2_cmd_error_reply_async(smb2,
                                                &err, SMB2_SESSION_SETUP,
                                                SMB2_STATUS_NOT_IMPLEMENTED, NULL, cb_data);
                        }
                }
        }
        if (!smb2->next_pdu) {
                smb2_set_error(smb2, "can not alloc pdu for authorization session setup request");
                smb2_close_context(smb2);
                return;
        }

        smb2_set_pdu_message_id(smb2, pdu, smb2->message_id);
        pdu->update_preauth_hash = 1;
        smb2_queue_pdu(smb2, pdu);
}

static void
smb2_negotiate_request_cb(struct smb2_context *smb2, int status, void *command_data, void *cb_data)
{
        struct connect_data *c_data = cb_data;
        struct smb2_server *server = c_data->server_context;
        struct smb2_negotiate_request *req = command_data;
        struct smb2_negotiate_reply rep;
        struct smb2_error_reply err;
        struct smb2_pdu *pdu;
        uint16_t dialects[SMB2_NEGOTIATE_MAX_DIALECTS];
        int dialect_count;
        int d;
        int dialect_index;
        struct smb2_timeval now;
        int will_sign = 0;

        memset(&rep, 0, sizeof(rep));
        memset(&err, 0, sizeof(err));
        smb2_set_error(smb2, "");

        if (status != SMB2_STATUS_SUCCESS) {
                /* context is being destroyed */
                return;
        }
        /* the first request lands here whatever its command; only a negotiate's payload is one */
        if (smb2->hdr.command != SMB2_NEGOTIATE && smb2->hdr.command != SMB1_NEGOTIATE) {
                smb2_set_error(smb2, "request %d before a negotiate", smb2->hdr.command);
                smb2_close_context(smb2);
                return;
        }

        /* assume we can always reply */
        smb2->credits = 128;

        /* negotiate highest version in request dialects */
        switch (smb2->version) {
        case SMB2_VERSION_ANY:
                dialect_count = 5;
                dialects[0] = SMB2_VERSION_0202;
                dialects[1] = SMB2_VERSION_0210;
                dialects[2] = SMB2_VERSION_0300;
                dialects[3] = SMB2_VERSION_0302;
                dialects[4] = SMB2_VERSION_0311;
                break;
        case SMB2_VERSION_ANY2:
                dialect_count = 2;
                dialects[0] = SMB2_VERSION_0202;
                dialects[1] = SMB2_VERSION_0210;
                break;
        case SMB2_VERSION_ANY3:
                dialect_count = 3;
                dialects[0] = SMB2_VERSION_0300;
                dialects[1] = SMB2_VERSION_0302;
                dialects[2] = SMB2_VERSION_0311;
                break;
        case SMB2_VERSION_0202:
        case SMB2_VERSION_0210:
        case SMB2_VERSION_0300:
        case SMB2_VERSION_0302:
        case SMB2_VERSION_0311:
        default:
                dialect_count = 1;
                dialects[0] = smb2->version;
                break;
        }

        if (req && smb2->pdu->header.command != SMB1_NEGOTIATE) {
                if (req->dialect_count == 0) {
                        /* windows does this crap */
                        /* alloc a pdu for another negotiate  request */
                        smb2->next_pdu = smb2_allocate_pdu(smb2, SMB2_NEGOTIATE, smb2_negotiate_request_cb, cb_data);
                        if (!smb2->next_pdu) {
                                smb2_set_error(smb2, "can not alloc pdu for second negotiate request");
                                smb2_close_context(smb2);
                        }
                        pdu = smb2_cmd_error_reply_async(smb2,
                                        &err, SMB2_NEGOTIATE, SMB2_STATUS_INVALID_PARAMETER, NULL, cb_data);
                        if (pdu == NULL) {
                                return;
                        }
                        smb2_set_pdu_message_id(smb2, pdu, smb2->message_id);
                        smb2_queue_pdu(smb2, pdu);
                        return;
                }
                smb2->dialect = 0;
                for (dialect_index = req->dialect_count - 1;
                               dialect_index >= 0; dialect_index--) {
                        for (d = dialect_count - 1; d >= 0; d--) {
                                if (dialects[d] == req->dialects[dialect_index]) {
                                        smb2->dialect = dialects[d];
                                        break;
                                }
                        }
                        if (smb2->dialect != 0) {
                                break;
                        }
                }

                if (dialect_index < 0) {
                        smb2_set_error(smb2, "No common dialects for protocol");
                        smb2_close_context(smb2);
                        return;
                }

                smb2_set_client_guid(smb2, req->client_guid);
        }
        else {
                /* an smb1-negotiate, list all dialects */
                smb2->dialect = SMB2_VERSION_WILDCARD;
        }

        smb3_init_preauth_hash(smb2);
        smb3_update_preauth_hash(smb2, smb2->in.niov - 1, &smb2->in.iov[1]);

        if (req) {
                rep.capabilities = SMB2_GLOBAL_CAP_LARGE_MTU;
                if (smb2->version == SMB2_VERSION_ANY  ||
                    smb2->version == SMB2_VERSION_ANY3 ||
                    smb2->version == SMB2_VERSION_0300 ||
                    smb2->version == SMB2_VERSION_0302 ||
                    smb2->version == SMB2_VERSION_0311) {
                        rep.capabilities |= SMB2_GLOBAL_CAP_ENCRYPTION;
                }

                /* update the context with the client capabilities */
                if (smb2->dialect > SMB2_VERSION_0202) {
                        if (req->capabilities & SMB2_GLOBAL_CAP_LARGE_MTU) {
                                smb2->supports_multi_credit = 1;
                        }
                }

                if (smb2->seal && (smb2->dialect == SMB2_VERSION_0300 ||
                                   smb2->dialect == SMB2_VERSION_0302)) {
                        if(!(req->capabilities & SMB2_GLOBAL_CAP_ENCRYPTION)) {
                                smb2_set_error(smb2, "Encryption requested but client "
                                               "does not support encryption.");
                                smb2_close_context(smb2);
                                return;
                        }
                }

                if (req->security_mode & SMB2_NEGOTIATE_SIGNING_REQUIRED) {
                        will_sign = 1;
                }

                /* Signing is enabled here, not required: the session is
                 * signed when the client requires it. Neither SMB 2.1 nor
                 * 3.1.1 makes it required otherwise (MS-SMB2 3.3.5.5.3);
                 * 3.1.1 only has the final session setup response signed,
                 * and a signed request gets a signed response whatever the
                 * session (3.3.4.1.1, smb2_queue_pdu()). */

                if (smb2->seal) {
                        smb2->sign = 0;
                } else if (will_sign) {
                        if (server->signing_enabled) {
                                smb2->sign = 1;
                        } else {
                                smb2_set_error(smb2, "Signing required but server "
                                               "does not have signing enabled.");
                                smb2_close_context(smb2);
                                return;
                        }
                }
        }

        rep.security_mode = (server->signing_enabled ? SMB2_NEGOTIATE_SIGNING_ENABLED : 0)|
                             (smb2->sign ? SMB2_NEGOTIATE_SIGNING_REQUIRED : 0);
        memcpy(rep.server_guid, server->guid, 16); /* TODO */
        rep.max_transact_size  = smb2->max_transact_size;;
        rep.max_read_size      = smb2->max_read_size;
        rep.max_write_size     = smb2->max_write_size;
        rep.dialect_revision   = smb2->dialect;
        /* only 3.1.1 negotiates a cipher, 3.0 and 3.0.2 always use AES-128-CCM */
        if (smb2->dialect != SMB2_VERSION_0311) {
                smb2->cypher = 0;
        }
        rep.cypher             = smb2->cypher;

        /* remember negotiated capabilites and security mode */
        smb2->capabilities = rep.capabilities;
        smb2->security_mode = rep.security_mode;

        now.tv_sec = time(NULL);
        now.tv_usec = 0;

        rep.system_time = smb2_timeval_to_win(&now);
        now.tv_sec = 0;
        rep.server_start_time = smb2_timeval_to_win(&now);

        rep.security_buffer_length = smb2_spnego_create_negotiate_reply_blob(
                                        smb2,
                                        (smb2->sec == SMB2_SEC_UNDEFINED || smb2->sec == SMB2_SEC_NTLMSSP),
                                        (void*)&rep.security_buffer);

        pdu = smb2_cmd_negotiate_reply_async(smb2, &rep, NULL, cb_data);
        if (rep.security_buffer) {
                free(rep.security_buffer);
        }
        if (pdu == NULL) {
                return;
        }

        smb2_set_pdu_message_id(smb2, pdu, smb2->message_id);
        pdu->update_preauth_hash = 1;
        smb2_queue_pdu(smb2, pdu);
        memcpy(smb2->negotiate_preauthhash, smb2->preauthhash, SMB2_PREAUTH_HASH_SIZE);

        if (req) {
                /* alloc a pdu for session request */
                smb2->next_pdu = smb2_allocate_pdu(smb2, SMB2_SESSION_SETUP, smb2_session_setup_request_cb, cb_data);
                if (!smb2->next_pdu) {
                        smb2_set_error(smb2, "can not alloc pdu for session setup request");
                        smb2_close_context(smb2);
                }
        }
        else {
                /* alloc a pdu for another negotiate  request */
                smb2->next_pdu = smb2_allocate_pdu(smb2, SMB2_NEGOTIATE, smb2_negotiate_request_cb, cb_data);
                if (!smb2->next_pdu) {
                        smb2_set_error(smb2, "can not alloc pdu for second negotiate request");
                        smb2_close_context(smb2);
                }
        }
}

static int
accept_cb(const int fd, void *cb_data)
{
        struct smb2_context **psmb2 = cb_data;
        struct smb2_context *smb2 = smb2_init_context();

        if (smb2 == NULL) {
                int err = errno;
                close(fd);
                return -err;
        }
        smb2->fd = fd;
        *psmb2 = smb2;
        return 0;
}

/* A rejected client must not stop the synchronous listener or its other sessions. */
static int
server_accept_cb(const int fd, void *cb_data)
{
        accept_cb(fd, cb_data);
        return 0;
}

int smb2_serve_port_async(const int fd, const int to_msecs, struct smb2_context **smb2)
{
        if (!smb2) {
                return -EINVAL;
        }
        *smb2 = NULL;
        return smb2_accept_connection_async(fd, to_msecs, accept_cb, smb2);
}

int smb2_serve_port(struct smb2_server *server, const int max_connections, smb2_client_connection cb, void *cb_data)
{
        struct smb2_context *smb2;
        struct connect_data *c_data = cb_data;
        fd_set rfds, wfds;
        int maxfd;
        int ready;
        short events;
        struct timeval timeout;
        int err = -1;
        static const char *default_domain = "WORKGROUP";
        time_t now;
#ifdef HAVE_LIBKRB5
        static time_t credential_renewal_time = 0;
#endif

        /* Without a random source no client can ever be served (each
         * context fails with ENOSYS): fail here, not by dropping every
         * connection. A source still seeding (EAGAIN) only rejects
         * connections until it is ready. */
        {
                uint8_t probe;

                if (smb2_random_bytes(&probe, 1) && errno == ENOSYS) {
                        return -ENOSYS;
                }
        }

        if (!server->max_transact_size) {
                server->max_transact_size = 0x100000;
                server->max_read_size = 0x100000;
                server->max_write_size = 0x100000;
        }
        if (!server->guid[0]) {
                memcpy(server->guid, "libsmb2-srvrguid", 16);
        }
        if (!server->hostname[0]) {
                gethostname(server->hostname, sizeof(server->hostname));
        }
        if (!server->domain[0]) {
                strncpy(server->domain, default_domain,
                               MIN(sizeof(server->domain),strlen(default_domain) + 1));
        }

#ifdef HAVE_LIBKRB5
        err = krb5_init_server_credentials(server, server->keytab_path);
        if (err) {
                return err;
        }
#endif
        if (server->quic) {
#ifdef HAVE_LIBQUIC
                err = smb2_quic_listen(server->port, max_connections, &server->fd);
                if (err != 0) {
                        snprintf(server->error, sizeof(server->error),
                                 "QUIC listen on port %u failed: %s, is the "
                                 "quic kernel module loaded?",
                                 server->port ? server->port : 443,
                                 strerror(-err));
                }
#else
                snprintf(server->error, sizeof(server->error),
                         "built without libquic");
                err = -EINVAL;
#endif
        } else {
                err = smb2_bind_and_listen(server->port, max_connections, &server->fd);
        }
        if (err != 0) {
                return err;
        }
        server->session_counter = 0x1234;
        server->listener_ready = 1;

        do {
                if (server->stop_requested) {
                        break;
                }

                /* select on the file descriptors of all active client connections and our server socket
                   for the first readable event
                */
                FD_ZERO(&rfds);
                FD_ZERO(&wfds);
                FD_SET(server->fd, &rfds);
                maxfd = server->fd;

                for (smb2 = smb2_active_contexts(); smb2; smb2 = smb2->next) {
                        if (SMB2_VALID_SOCKET(smb2_get_fd(smb2))) {
                                events = smb2_which_events(smb2);
                                if (events) {
                                        if (events & POLLIN) {
                                                FD_SET(smb2_get_fd(smb2), &rfds);
                                        }
                                        if (events & POLLOUT) {
                                                FD_SET(smb2_get_fd(smb2), &wfds);
                                        }
                                        if (smb2_get_fd(smb2) > (t_socket)maxfd) {
                                                maxfd = smb2_get_fd(smb2);
                                        }
                                }
                        }
                }

                if (server->extra_fdset) {
                        server->extra_fdset(server, &rfds, &wfds, &maxfd);
                }

                /* 100ms select timeout to allow periodic pdu timeouts */
                timeout.tv_sec = 0;
                timeout.tv_usec = 100000;

                ready = select(
                            maxfd + 1,
                            &rfds,
                            &wfds,
                            NULL,
                            (timeout.tv_sec > 0 || timeout.tv_usec >= 0) ? &timeout : NULL
                           );

                if (ready > 0) {
                        now = time(NULL);

                        /* for each client context ready to read, process that context */
                        for (smb2 = smb2_active_contexts(); smb2; smb2 = smb2->next) {
                                if (SMB2_VALID_SOCKET(smb2_get_fd(smb2)) && FD_ISSET(smb2_get_fd(smb2), &rfds)) {
                                        if (smb2_service(smb2, POLLIN) < 0) {
                                                smb2_set_error(smb2, "smb2_service (in) failed with : "
                                                                "%s", smb2_get_error(smb2));
                                                smb2_close_context(smb2);
                                        }
                                        err = 0;
                                }
                                if (SMB2_VALID_SOCKET(smb2_get_fd(smb2)) && FD_ISSET(smb2_get_fd(smb2), &wfds)) {
                                        if (smb2_service(smb2, POLLOUT) < 0) {
                                                smb2_set_error(smb2, "smb2_service (out) failed with : "
                                                                "%s", smb2_get_error(smb2));
                                                smb2_close_context(smb2);
                                        }
                                }
                                if (!SMB2_VALID_SOCKET(smb2->fd) && ((time(NULL) - now) > (smb2->timeout)))
                                {
                                        smb2_set_error(smb2, "Timeout expired and no connection exists");
                                        smb2_close_context(smb2);
                                }
                                if (smb2->timeout) {
                                        smb2_timeout_pdus(smb2);
                                }
                        }

                        if (FD_ISSET(server->fd, &rfds)) {
                                smb2 = NULL;
                                err = smb2_accept_connection_async(server->fd, 10,
                                                                   server_accept_cb, &smb2);
                                if (!err && smb2) {
                                        smb2_add_active_context(smb2);
                                        c_data = calloc(1, sizeof(struct connect_data));
                                        if (c_data == NULL) {
                                                smb2_set_error(smb2, "Failed to allocate connect_data");
                                                smb2_close_context(smb2);
                                                continue;
                                        }
                                        c_data->server_context = server;
                                        smb2->connect_data = c_data;

                                        /* alloc a pdu for first server request */
                                        smb2->pdu = smb2_allocate_pdu(smb2, SMB2_NEGOTIATE, smb2_negotiate_request_cb, c_data);
                                        if (!smb2->pdu) {
                                                smb2_set_error(smb2, "can not alloc pdu for request");
                                                smb2_close_context(smb2);
                                                continue;
                                        }
                                        /* got a new smb2 context with a connection, enlist it and tell user */
                                        smb2->owning_server = server;
                                        smb2->max_transact_size = server->max_transact_size;
                                        smb2->max_read_size     = server->max_read_size;
                                        smb2->max_write_size    = server->max_write_size;

                                        if (cb) {
                                                cb(smb2, cb_data);
                                        }
#ifdef HAVE_LIBQUIC
                                        if (server->quic &&
                                            smb2_quic_server_handshake_start(smb2,
                                                        server->quic_cert_file,
                                                        server->quic_key_file) < 0) {
                                                smb2_close_context(smb2);
                                        }
#endif
                                }
                                else if (err) {
                                        break;
                                }
                        }

                        /* cull connection-less servers here (servers who's client has disconnected)
                         * do only one per iteration since active list changes on destroy
                         */
                        for (smb2 = smb2_active_contexts(); smb2; smb2 = smb2->next) {
                                if (smb2_is_server(smb2)) {
                                        if (!SMB2_VALID_SOCKET(smb2_get_fd(smb2))) {
                                                if (server->handlers && server->handlers->destruction_event) {
                                                        server->handlers->destruction_event(server, smb2);
                                                }
                                                smb2_destroy_context(smb2);
                                                break;
                                        }
                                }
                                /* client connections are destroyed when they timeout or get disconnected */
                        }

                        if (server->extra_service) {
                                server->extra_service(server, &rfds, &wfds);
                        }
                } else if (ready == 0) {
                        /* timeout: still drive extra FDs for timers / idle */
                        if (server->extra_service) {
                                FD_ZERO(&rfds);
                                FD_ZERO(&wfds);
                                server->extra_service(server, &rfds, &wfds);
                        }
                }
#ifdef HAVE_LIBKRB5
                /* renew kerberos credentials daily (non-fatal on failure) */
                time(&now);

                if (credential_renewal_time < now) {
                        int rerr;

                        credential_renewal_time = now + 60*60*24;
                        rerr = krb5_renew_server_credentials(server);
                        if (rerr) {
                                /* Keep serving; NTLM/guest still work. */
                                if (server->error[0]) {
                                        fprintf(stderr,
                                                "smb2_serve_port: Kerberos "
                                                "credential renew failed: %s\n",
                                                server->error);
                                }
                        }
                }
#endif
        }
        while (err == 0 && !server->stop_requested);

        server->listener_ready = 0;
        close(server->fd);
        server->fd = -1;

        while (smb2_active_contexts()) {
                smb2 = smb2_active_contexts();
                smb2_destroy_context(smb2);
        }
#ifdef HAVE_LIBKRB5
        krb5_free_server_credentials(server);
#endif
        return err;
}
