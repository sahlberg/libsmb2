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

#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif

#ifdef HAVE_SYS_UNISTD_H
#include <sys/unistd.h>
#endif

#include <stdarg.h>
#include <stdio.h>

#ifdef HAVE_TIME_H
#include <time.h>
#endif

#ifdef HAVE_SYS_TIME_H
#include <sys/time.h>
#endif

#ifdef HAVE_SYS_SOCKET_H
#include <sys/socket.h>
#endif

#ifdef HAVE_ERRNO_H
#include <errno.h>
#endif

#ifdef HAVE_SYS_ERRNO_H
#include <sys/errno.h>
#endif

#ifdef HAVE_FCNTL_H
#include <fcntl.h>
#endif

#ifdef HAVE_SYS_FCNTL_H
#include <sys/fcntl.h>
#endif

#ifdef HAVE_SYS_RANDOM_H
#include <sys/random.h>
#endif

#include "compat.h"

#ifdef HAVE_OPENSSL
#include <limits.h>
#include <openssl/rand.h>
#endif

#if defined(_WIN32) && !defined(_XBOX) && !defined(_WIN32_WCE)
#include <bcrypt.h>
#elif defined(__vita__)
#include <psp2/kernel/rng.h>
#elif defined(PS3_PPU_PLATFORM)
#include <lv2/system.h>
#elif defined(PS4_PLATFORM)
/* The packaged OpenOrbis toolchains differ in their high-level headers.
 * Use the public libSceSysmodule and libSceRandom export signatures. */
#define SMB2_PS4_RANDOM_MODULE 0x00ba
extern int32_t sceSysmoduleIsLoaded(int module);
extern int32_t sceSysmoduleLoadModule(int module);
extern int32_t sceRandomGetRandomNumber(uint8_t *buf, size_t size);
#elif defined(__SWITCH__)
#include <switch/result.h>
#include <switch/services/csrng.h>
#elif defined(__3DS__)
#include <3ds/types.h>
#include <3ds/synchronization.h>
#include <3ds/result.h>
#include <3ds/services/ps.h>
#elif defined(ESP_PLATFORM)
#include <esp_idf_version.h>
#include <sdkconfig.h>
#if defined(CONFIG_ESP_WIFI_ENABLED) || defined(CONFIG_ESP32_WIFI_ENABLED)
/* The Wi-Fi RF wake lock was introduced in these SDK maintenance releases. */
#if ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(5, 1, 2) || \
    (ESP_IDF_VERSION_MAJOR == 5 && ESP_IDF_VERSION_MINOR == 0 && ESP_IDF_VERSION_PATCH >= 6) || \
    (ESP_IDF_VERSION_MAJOR == 4 && ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(4, 4, 7))
#define SMB2_ESP_WIFI_RANDOM 1
#include <esp_log.h>
#include <esp_random.h>
#include <esp_wifi.h>
#endif
#endif
#ifndef SMB2_ESP_WIFI_RANDOM
/* Without Wi-Fi, or on older SDKs: the hardware generator as it is. */
#define SMB2_ESP_HW_RANDOM 1
#if ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(4, 4, 0)
#include <esp_random.h>
#else
#include <esp_system.h>
#endif
#endif
#elif defined(SMB2_PICO_RAND)
#include <pico/rand.h>
#endif

#include "smb2.h"
#include "libsmb2.h"
#include "libsmb2-private.h"
#include "slist.h"

#define MAX_URL_SIZE 1024

/* This is a list of all allocated contexts so servers can iterate over each
 * it should probably be moved to the server context and a callback registered
 * here to tell the server when a context is destroyed, but this works
 */
static struct smb2_context *active_contexts;

static int
smb2_parse_args(struct smb2_context *smb2, char *args)
{
        while (args && *args != 0) {
                char *next, *value;

                next = strchr(args, '&');
                if (next) {
                        *(next++) = '\0';
                }

                value = strchr(args, '=');
                if (value) {
                        *(value++) = '\0';
                }

                if (!strcmp(args, "seal")) {
                        /* bare "seal" or "seal=1" requires encryption;
                         * "seal=0" explicitly disables it. Leaving the
                         * argument out entirely keeps the default
                         * (SMB2_SEAL_MAYBE): advertise but don't require.
                         */
                        if (value && !strcmp(value, "0")) {
                                smb2_set_seal(smb2, 0);
                        } else {
                                smb2_set_seal(smb2, 1);
                        }
                } else if (!strcmp(args, "sign")) {
                        smb2_set_sign(smb2, 1);
                } else if (!strcmp(args, "ndr3264")) {
                        smb2->ndr = 0;
                } else if (!strcmp(args, "ndr32")) {
                        smb2->ndr = 1;
                } else if (!strcmp(args, "ndr64")) {
                        smb2->ndr = 2;
                } else if (!strcmp(args, "le")) {
                        smb2->endianness = 0;
                } else if (!strcmp(args, "be")) {
                        smb2->endianness = 1;
                } else if (!strcmp(args, "sec")) {
                        if (!value) {
                                smb2_set_error(smb2, "Missing value for "
                                               "argument: %s", args);
                                return -1;
                        }
                        smb2->anonymous_requested = 0;
                        if(!strcmp(value, "krb5")) {
                                smb2->sec = SMB2_SEC_KRB5;
                        } else if(!strcmp(value, "krb5cc")) {
                                smb2->sec = SMB2_SEC_KRB5;
                                smb2->use_cached_creds = 1;
                        } else if(!strcmp(value, "iakerb")) {
                                /* Password is required: the AS-REQ is built
                                 * locally and the server proxies it. */
                                smb2->sec = SMB2_SEC_IAKERB;
                                smb2->use_cached_creds = 1;
                        } else if (!strcmp(value, "ntlmssp")) {
                                smb2->sec = SMB2_SEC_NTLMSSP;
                        } else if (!strcmp(value, "none")) {
                                smb2_set_authentication(smb2, SMB2_SEC_NONE);
                        } else {
                                smb2_set_error(smb2, "Unknown sec= argument: "
                                               "%s", value);
                                return -1;
                        }
                } else if (!strcmp(args, "anonymous")) {
                        smb2_set_authentication(smb2, SMB2_SEC_NONE);
                } else if (!strcmp(args, "vers")) {
                        if (!value) {
                                smb2_set_error(smb2, "Missing value for "
                                               "argument: %s", args);
                                return -1;
                        }
                        if(!strcmp(value, "2")) {
                                smb2->version = SMB2_VERSION_ANY2;
                        } else if(!strcmp(value, "3")) {
                                smb2->version = SMB2_VERSION_ANY3;
                        } else if(!strcmp(value, "2.02")) {
                                smb2->version = SMB2_VERSION_0202;
                        } else if(!strcmp(value, "2.10")) {
                                smb2->version = SMB2_VERSION_0210;
                        } else if(!strcmp(value, "3.0") ||
                                  !strcmp(value, "3.00")) {
                                smb2->version = SMB2_VERSION_0300;
                        } else if(!strcmp(value, "3.02")) {
                                smb2->version = SMB2_VERSION_0302;
                        } else if(!strcmp(value, "3.1.1")) {
                                smb2->version = SMB2_VERSION_0311;
                        } else {
                                smb2_set_error(smb2, "Unknown vers= argument: "
                                               "%s", value);
                                return -1;
                        }
                } else if (!strcmp(args, "timeout")) {
                        if (!value) {
                                smb2_set_error(smb2, "Missing value for "
                                               "argument: %s", args);
                                return -1;
                        }
                        smb2->timeout = (int)strtol(value, NULL, 10);
                } else if (!strcmp(args, "quic")) {
#ifdef HAVE_LIBQUIC
                        smb2->quic = 1;
#else
                        smb2_set_error(smb2, "quic: built without libquic");
                        return -1;
#endif
                } else if (!strcmp(args, "rdma")) {
#ifdef HAVE_LIBRDMACM
                        smb2->rdma = 1;
#else
                        smb2_set_error(smb2, "rdma: built without "
                                       "librdmacm");
                        return -1;
#endif
                } else {
                        smb2_set_error(smb2, "Unknown argument: %s", args);
                        return -1;
                }
                args = next;
        }

        if (smb2->seal) {
                switch (smb2->version) {
                case SMB2_VERSION_ANY:
                        smb2->version = SMB2_VERSION_ANY3;
                        break;
                case SMB2_VERSION_ANY3:
                case SMB2_VERSION_0300:
                case SMB2_VERSION_0302:
                case SMB2_VERSION_0311:
                        break;
                default:
                        smb2_set_error(smb2, "Can only use seal with SMB3");
                        return -1;
                }
        }

        return 0;
}

struct smb2_url *smb2_parse_url(struct smb2_context *smb2, const char *url)
{
        struct smb2_url *u;
        char *ptr, *tmp, str[MAX_URL_SIZE];
        char *args;
        char *shared_folder;
        size_t len_shared_folder;

        if (strncmp(url, "smb://", 6)) {
                smb2_set_error(smb2, "URL does not start with 'smb://'");
                return NULL;
        }
        if (strlen(url + 6) >= MAX_URL_SIZE) {
                smb2_set_error(smb2, "URL is too long");
                return NULL;
        }

        strncpy(str, url + 6, MAX_URL_SIZE);
        args = strchr(str, '?');
        if (args) {
                *(args++) = '\0';
                if (smb2_parse_args(smb2, args) != 0) {
                        return NULL;
                }
        }

        u = calloc(1, sizeof(struct smb2_url));
        if (u == NULL) {
                smb2_set_error(smb2, "Failed to allocate smb2_url");
                return NULL;
        }

        ptr = str;

        shared_folder = strchr(ptr, '/');
        if (!shared_folder) {
                smb2_set_error(smb2, "Wrong URL format");
                smb2_destroy_url(u);
                return NULL;
        }
        len_shared_folder = strlen(shared_folder);

        /* domain */
        if ((tmp = strchr(ptr, ';')) != NULL && strlen(tmp) > len_shared_folder) {
                *(tmp++) = '\0';
                u->domain = strdup(ptr);
                ptr = tmp;
        }
        /* user */
        if ((tmp = strchr(ptr, '@')) != NULL && strlen(tmp) > len_shared_folder) {
                *(tmp++) = '\0';
                u->user = strdup(ptr);
                ptr = tmp;
        }
        /* server */
        if ((tmp = strchr(ptr, '/')) != NULL) {
                *(tmp++) = '\0';
                u->server = strdup(ptr);
                ptr = tmp;
        }

        /* Do we just have a share or do we have both a share and an object */
        tmp = strchr(ptr, '/');

        /* We only have a share */
        if (tmp == NULL) {
                u->share = strdup(ptr);
                return u;
        }

        /* we have both share and object path */
        *(tmp++) = '\0';
        u->share = strdup(ptr);
        u->path = strdup(tmp);

        return u;
}

void smb2_destroy_url(struct smb2_url *url)
{
        if (url == NULL) {
                return;
        }
        free(discard_const(url->domain));
        free(discard_const(url->user));
        free(discard_const(url->server));
        free(discard_const(url->share));
        free(discard_const(url->path));
        free(url);
}


/* Set during application startup, before the first context is used. */
static smb2_random_provider random_provider;

#ifdef SMB2_WEAK_RANDOM
/* Not cryptographically secure: a Weyl sequence through a 32-bit integer
 * hash, seeded from addresses and, where there is one, the clock. 32-bit
 * arithmetic only, for the oldest console compilers. */
static uint32_t weak_state;

static int
smb2_weak_random_bytes(void *buf, uint32_t len)
{
        uint8_t *p = buf;
        uint32_t local = 0;

        if (weak_state == 0) {
                weak_state = (uint32_t)(uintptr_t)&weak_state ^
                             ((uint32_t)(uintptr_t)&local << 7) ^
                             (uint32_t)(uintptr_t)buf;
#ifdef HAVE_TIME_H
                weak_state ^= (uint32_t)time(NULL) * 2654435761U;
#endif
                weak_state |= 1;
        }
        while (len) {
                uint32_t z = (weak_state += 0x9e3779b9U);
                int i;

                z ^= z >> 16;
                z *= 0x7feb352dU;
                z ^= z >> 15;
                z *= 0x846ca68bU;
                z ^= z >> 16;
                for (i = 0; i < 4 && len; i++, len--) {
                        *p++ = (uint8_t)z;
                        z >>= 8;
                }
        }
        return 0;
}
#endif

void
smb2_set_random_provider(smb2_random_provider provider)
{
        random_provider = provider;
}

int
smb2_random_bytes(void *buf, uint32_t len)
{
        uint8_t *p = buf;

        if (random_provider) {
                int err = random_provider(p, len);
                if (err) {
                        errno = err;
                        return -1;
                }
                return 0;
        }
#if defined(_WIN32) && !defined(_XBOX) && !defined(_WIN32_WCE)
        if (!BCRYPT_SUCCESS(BCryptGenRandom(NULL, p, len,
                                            BCRYPT_USE_SYSTEM_PREFERRED_RNG))) {
                errno = EIO;
                return -1;
        }
        return 0;
#elif defined(__vita__) || defined(PS3_PPU_PLATFORM) || defined(PS4_PLATFORM)
#ifdef PS4_PLATFORM
        if (sceSysmoduleIsLoaded(SMB2_PS4_RANDOM_MODULE) != 0 &&
            sceSysmoduleLoadModule(SMB2_PS4_RANDOM_MODULE) != 0 &&
            sceSysmoduleIsLoaded(SMB2_PS4_RANDOM_MODULE) != 0) {
                errno = EIO;
                return -1;
        }
#endif
        /* Both the Vita and PS4 services accept at most 64 bytes per call. */
        while (len) {
                size_t chunk = MIN(len, 64);
#ifdef __vita__
                int failed = sceKernelGetRandomNumber(p, chunk) != 0;
#elif defined(PS3_PPU_PLATFORM)
                int failed = sysGetRandomNumber(p, chunk) != 0;
#else
                int failed = sceRandomGetRandomNumber(p, chunk) != 0;
#endif
                if (failed) {
                        errno = EIO;
                        return -1;
                }
                p += chunk;
                len -= chunk;
        }
        return 0;
#elif defined(SMB2_ESP_WIFI_RANDOM)
        /* Keep RF entropy enabled for the entire hardware RNG read. */
        if (esp_wifi_force_wakeup_acquire() != ESP_OK) {
                /* Wi-Fi not started (an Ethernet-only board): the hardware
                 * generator as it is, pseudo-random without an entropy
                 * source, rather than failing. */
                static int warned;

                if (!warned) {
                        warned = 1;
                        ESP_LOGW("libsmb2", "Wi-Fi is not started (an "
                                 "Ethernet-only board?): random bytes are "
                                 "pseudo-random; start Wi-Fi first, or "
                                 "register a source with "
                                 "smb2_set_random_provider()");
                }
                esp_fill_random(p, len);
                return 0;
        }
        esp_fill_random(p, len);
        if (esp_wifi_force_wakeup_release() != ESP_OK) {
                errno = EIO;
                return -1;
        }
        return 0;
#elif defined(SMB2_ESP_HW_RANDOM)
        /* Truly random while an entropy source is on (Wi-Fi, Bluetooth or
         * bootloader_random_enable()), pseudo-random otherwise: still far
         * better than failing, or than the consoles' fallback. */
        esp_fill_random(p, len);
        return 0;
#elif defined(SMB2_PICO_RAND)
        /* The SDK's pico_rand: the RP2350's TRNG (Pico 2 W); on the RP2040
         * (Pico W), its ring oscillator's random bit mixed with timers and
         * the board ID. */
        while (len) {
                uint32_t r = get_rand_32();
                int i;

                for (i = 0; i < 4 && len; i++, len--) {
                        *p++ = (uint8_t)r;
                        r >>= 8;
                }
        }
        return 0;
#elif defined(__amigaos4__)
        return smb2_amiga_random_bytes(p, len);
#elif defined(__SWITCH__) || defined(__3DS__)
        {
                Result rc;
#ifdef __SWITCH__
                rc = csrngInitialize();
                if (R_SUCCEEDED(rc)) {
                        rc = csrngGetRandomBytes(p, len);
                        csrngExit();
                }
#else
                /* libctru increments its reference count before publishing the handle. */
                static LightLock ps_lock = 1;
                LightLock_Lock(&ps_lock);
                rc = psInit();
                if (R_SUCCEEDED(rc)) {
                        rc = PS_GenerateRandomBytes(p, len);
                        psExit();
                }
                LightLock_Unlock(&ps_lock);
#endif
                if (R_FAILED(rc)) {
                        errno = EIO;
                        return -1;
                }
                return 0;
        }
#elif defined(HAVE_ARC4RANDOM_BUF) && \
        !(defined(__linux__) && (defined(HAVE_GETRANDOM) || defined(HAVE_DEV_URANDOM)))
        arc4random_buf(p, len);
        return 0;
#else
#ifdef HAVE_GETRANDOM
        while (len) {
                /* Fail promptly while the Linux kernel is still seeding. */
                ssize_t n = getrandom(p, len,
#ifdef GRND_NONBLOCK
                                      GRND_NONBLOCK
#else
                                      0
#endif
                );
                if (n > 0) {
                        p += n;
                        len -= n;
                } else if (n == 0) {
                        errno = EIO;
                        return -1;
                } else if (errno != EINTR) {
#ifdef HAVE_DEV_URANDOM
                        if (errno == ENOSYS || errno == EPERM) {
                                break;
                        }
#endif
                        return -1;
                }
        }
        if (!len) {
                return 0;
        }
#endif
#ifdef HAVE_DEV_URANDOM
        {
                int fd = open("/dev/urandom", O_RDONLY);
                int err = 0;
                if (fd < 0) {
                        return -1;
                }
                while (len) {
                        ssize_t n = read(fd, p, len);
                        if (n > 0) {
                                p += n;
                                len -= n;
                        } else if (n == 0 || errno != EINTR) {
                                err = n == 0 ? EIO : errno;
                                break;
                        }
                }
                close(fd);
                if (err) {
                        errno = err;
                        return -1;
                }
                return 0;
        }
#elif defined(HAVE_OPENSSL)
        while (len) {
                int chunk = len > INT_MAX ? INT_MAX : (int)len;
                if (RAND_bytes(p, chunk) != 1) {
                        errno = EIO;
                        return -1;
                }
                p += chunk;
                len -= chunk;
        }
        return 0;
#elif defined(SMB2_WEAK_RANDOM)
        return smb2_weak_random_bytes(p, len);
#else
#pragma message("libsmb2: no random source known for this platform: smb2_init_context() fails with ENOSYS unless the application registers one with smb2_set_random_provider()")
        errno = ENOSYS;
        return -1;
#endif
#endif
}

/* These ports open an OS device or service for each entropy read. */
int
smb2_random_nonce(struct smb2_context *smb2 _U_, void *buf, int use_gcm)
{
        const uint32_t len = use_gcm ? 12 : 11;

#ifdef SMB2_BATCH_NONCES
        if (!random_provider) {
                if (smb2->nonce_bytes_left < len) {
                        smb2->nonce_bytes_left = 0;
                        if (smb2_random_bytes(smb2->nonce_bytes, sizeof(smb2->nonce_bytes))) {
                                return -1;
                        }
                        smb2->nonce_bytes_left = sizeof(smb2->nonce_bytes);
                }
                smb2->nonce_bytes_left -= len;
                memcpy(buf, smb2->nonce_bytes + smb2->nonce_bytes_left, len);
                return 0;
        }
#endif
        return smb2_random_bytes(buf, len);
}

struct smb2_context *smb2_init_context(void)
{
        struct smb2_context *smb2;
        char buf[1024] _U_;
        int ret;

        smb2 = calloc(1, sizeof(struct smb2_context));
        if (smb2 == NULL) {
                errno = ENOMEM;
                return NULL;
        }
        ret = getlogin_r(buf, sizeof(buf));
        smb2_set_user(smb2, ret == 0 ? buf : "Guest");
        smb2->fd = SMB2_INVALID_SOCKET;
        smb2->connecting_fds = NULL;
        smb2->connecting_fds_count = 0;
        smb2->addrinfos = NULL;
        smb2->next_addrinfo = NULL;
        smb2->sec = SMB2_SEC_UNDEFINED;
        smb2->version = SMB2_VERSION_ANY;
        smb2->ndr = 1;

        if (smb2_random_bytes(smb2->client_challenge,
                              sizeof(smb2->client_challenge)) ||
            smb2_random_bytes(smb2->salt, sizeof(smb2->salt)) ||
            smb2_random_bytes(smb2->client_guid, sizeof(smb2->client_guid))) {
                int err = errno;
                smb2_destroy_context(smb2);
                errno = err;
                return NULL;
        }

        smb2->session_key = NULL;

        return smb2;
}

/*
 * Only the contexts a server accepts are on the list, from the server's own
 * loop: client contexts never touch it, so threads that each create and
 * destroy their own contexts do not race on it.
 */
void smb2_add_active_context(struct smb2_context *smb2)
{
        SMB2_LIST_ADD(&active_contexts, smb2);
        smb2->on_active_list = 1;
}

void smb2_destroy_context(struct smb2_context *smb2)
{
        if (smb2 == NULL) {
                return;
        }

        smb2_close_connecting_fds(smb2);

        if (SMB2_VALID_SOCKET(smb2->fd)) {
                if (smb2->change_fd) {
                        smb2->change_fd(smb2, smb2->fd, SMB2_DEL_FD);
                }
                close(smb2->fd);
                smb2->fd = SMB2_INVALID_SOCKET;
        }
        smb2_quic_reset(smb2);
        smb2_rdma_reset(smb2);

        /*
         * Complete every PDU that is still queued with SMB2_STATUS_SHUTDOWN.
         * A callback may queue another PDU (e.g. close a file when its read
         * fails), so repeat until all the queues are empty.
         */
        while (smb2->outqueue || smb2->pdu || smb2->next_pdu ||
               smb2->waitqueue) {
                while (smb2->outqueue) {
                        struct smb2_pdu *pdu = smb2->outqueue;
                        struct smb2_pdu *p;

                        smb2->outqueue = pdu->next;
                        /*
                         * An unsent compound is still chained: every PDU
                         * in it has its own callback, and smb2_free_pdu()
                         * frees the whole chain.
                         */
                        for (p = pdu; p; p = p->next_compound) {
                                if (p->cb) {
                                        p->cb(smb2, SMB2_STATUS_SHUTDOWN,
                                              NULL, p->cb_data);
                                }
                        }
                        smb2_free_pdu(smb2, pdu);
                }
                if (smb2->pdu) {
                        struct smb2_pdu *pdu = smb2->pdu;

                        smb2->pdu = NULL;
                        if (pdu->cb) {
                                pdu->cb(smb2, SMB2_STATUS_SHUTDOWN, NULL,
                                        pdu->cb_data);
                        }
                        smb2_free_pdu(smb2, pdu);
                }
                if (smb2->next_pdu) {
                        struct smb2_pdu *pdu = smb2->next_pdu;

                        smb2->next_pdu = NULL;
                        if (pdu->cb) {
                                pdu->cb(smb2, SMB2_STATUS_SHUTDOWN, NULL,
                                        pdu->cb_data);
                        }
                        smb2_free_pdu(smb2, pdu);
                }
                while (smb2->waitqueue) {
                        struct smb2_pdu *pdu = smb2->waitqueue;

                        smb2->waitqueue = pdu->next;
                        if (pdu->cb) {
                                pdu->cb(smb2, SMB2_STATUS_SHUTDOWN, NULL,
                                        pdu->cb_data);
                        }
                        if (pdu == smb2->pdu) {
                                smb2->pdu = NULL;
                        }
                        smb2_free_pdu(smb2, pdu);
                }
        }
        /*
         * Free any handles the caller did not close, as documented.
         * Callbacks above (e.g. a close racing the teardown) already
         * unlinked theirs.
         */
        while (smb2->fhs) {
                free_smb2fh(smb2, smb2->fhs);
        }
        while (smb2->dirs) {
                free_smb2dir(smb2, smb2->dirs);
        }
        smb2_free_iovector(smb2, &smb2->in);

        if (smb2->connect_cb) {
           smb2->connect_cb(smb2, SMB2_STATUS_CANCELLED,
                         NULL, smb2->connect_data);
           smb2->connect_cb = NULL;
        }
        free(smb2->session_key);
        smb2->session_key = NULL;

        free(discard_const(smb2->user));
        free(smb2->local_user);
        free(discard_const(smb2->server));
        free(discard_const(smb2->share));
        free(discard_const(smb2->password));
        free(discard_const(smb2->domain));
        free(discard_const(smb2->workstation));
        free(smb2->enc);

#ifdef HAVE_LIBKRB5
        if (smb2->cred_handle) {
                OM_uint32 min;
                (void) gss_release_cred(&min, &smb2->cred_handle);
                smb2->cred_handle = NULL;
        }
#endif
        if (smb2->connect_data) {
            free_c_data(smb2, smb2->connect_data);  /* sets smb2->connect_data to NULL */
        }

        if (smb2->on_active_list) {
                SMB2_LIST_REMOVE(&active_contexts, smb2);
        }
        free(smb2);
}

struct smb2_context *smb2_active_contexts(void)
{
        return active_contexts;
}

int smb2_context_active(struct smb2_context *smb2)
{
        struct smb2_context *context = active_contexts;

        while (context) {
                if (smb2 == context) {
                        return 1;
                }
                context = context->next;
        }
        return 0;
}

void smb2_free_iovector(struct smb2_context *smb2, struct smb2_io_vectors *v)
{
        int i;

        for (i = 0; i < v->niov; i++) {
                if (v->iov[i].free) {
                        v->iov[i].free(v->iov[i].buf);
                }
        }
        v->niov = 0;
        v->total_size = 0;
        v->num_done = 0;
}

struct smb2_iovec *smb2_add_iovector(struct smb2_context *smb2,
                                    struct smb2_io_vectors *v,
                                    uint8_t *buf, size_t len,
                                    void (*free_cb)(void *))
{
                struct smb2_iovec *iov;
                /* Bounds checking */
                if (v->niov >= SMB2_MAX_VECTORS) {
                        smb2_set_error(smb2, "Too many I/O vectors");
                        /* Avoid leaks for caller-provided buffers */
                        if (free_cb && buf) {
                                free_cb(buf);
                        }
                        return NULL;
                }

                iov = &v->iov[v->niov];
                v->iov[v->niov].buf = buf;
                v->iov[v->niov].len = len;
                v->iov[v->niov].free = free_cb;
        v->total_size += len;
        v->niov++;

        return iov;
}

#ifndef _IOP
static void smb2_set_error_string(struct smb2_context *smb2, const char * error_string, va_list args)
{
        char errstr[MAX_ERROR_SIZE] = {0};
#ifdef _XBOX
        if (_vsnprintf(errstr, MAX_ERROR_SIZE, error_string, args) < 0) {
#else
        if (vsnprintf(errstr, MAX_ERROR_SIZE, error_string, args) < 0) {
#endif
                strncpy(errstr, "could not format error string!",
                        MAX_ERROR_SIZE);
        }
        strncpy(smb2->error_string, errstr, MAX_ERROR_SIZE);
}
#endif /* _IOP */


void smb2_set_error(struct smb2_context *smb2, const char *error_string, ...)
{
#ifndef _IOP
        va_list ap;

        if (!smb2)
                return;
        if (!error_string || !*error_string)
                smb2->nterror = 0;
        va_start(ap, error_string);
        smb2_set_error_string(smb2, error_string, ap);
        va_end(ap);
        if(smb2->error_cb) {
                smb2->error_cb(smb2, smb2_get_error(smb2));
        }
#endif
}

void smb2_register_error_callback(struct smb2_context *smb2,
                    smb2_error_cb error_cb)
{
        smb2->error_cb = error_cb;
}

void smb2_set_nterror(struct smb2_context *smb2, int nterror, const char *error_string, ...)
{
        if (!smb2)
                return;
#ifndef _IOP
        {
                va_list ap;

                va_start(ap, error_string);
                smb2_set_error_string(smb2, error_string, ap);
                va_end(ap);
        }
#endif
        smb2->nterror = nterror;
}

const char *smb2_get_error(struct smb2_context *smb2)
{
        return smb2 ? smb2->error_string : "";
}

int smb2_get_nterror(struct smb2_context *smb2)
{
        return smb2 ? smb2->nterror : 0;
}

void smb2_set_client_guid(struct smb2_context *smb2, const uint8_t guid[SMB2_GUID_SIZE])
{
        memcpy(smb2->client_guid, guid, SMB2_GUID_SIZE);
}

const char *smb2_get_client_guid(struct smb2_context *smb2)
{
        return smb2->client_guid;
}

const char *smb2_get_server_guid(struct smb2_context *smb2)
{
        return smb2->server_guid;
}

int smb2_get_application_key(struct smb2_context *smb2, uint8_t key[16])
{
        if (smb2->session_key == NULL || smb2->session_key_size == 0) {
                smb2_set_error(smb2, "No session key");
                return -EINVAL;
        }
        memcpy(key, smb2->application_key, SMB2_KEY_SIZE);
        return 0;
}
 
uint16_t smb2_get_dialect(struct smb2_context *smb2)
{
        return smb2->dialect;
}

int smb2_get_ndr(struct smb2_context *smb2)
{
        return smb2->ndr;
}

int smb2_get_endianness(struct smb2_context *smb2)
{
        return smb2->endianness;
}

void smb2_set_security_mode(struct smb2_context *smb2, uint16_t security_mode)
{
        smb2->security_mode = security_mode;
}

#if !defined(_XBOX) && !defined(_IOP) && !defined(__amigaos4__) && !defined(__AMIGA__) && !defined(__AROS__)
/*
 * Does name match the host part of the server string ?
 *
 * smb2->server can carry a port, and IPv6 is in [...] form, exactly as
 * smb2_connect_async() parses it. NTLM_USER_FILE is keyed on the host
 * alone, and a key in that file can not contain a port anyway since the
 * colon is the field separator, so compare only the host part. Comparing
 * the whole string meant that a URL naming a port never matched anything
 * in the file, the client then had no password, and it silently fell
 * back to an anonymous session.
 */
static int
server_host_matches(const char *server, const char *name)
{
        const char *host, *end;
        size_t len;

        if (server == NULL || name == NULL) {
                return 0;
        }

        host = server;
        if (host[0] == '[') {
                host++;
                end = strchr(host, ']');
                if (end == NULL) {
                        return 0;
                }
                len = (size_t)(end - host);
        } else {
                end = strchr(host, ':');
                len = end ? (size_t)(end - host) : strlen(host);
        }

        return strlen(name) == len && !strncmp(name, host, len);
}

/*
 * Does the user field of an NTLM_USER_FILE line name this user ?
 * Windows user names are case insensitive, so compare them that way.
 */
static int
user_matches(const char *user, const char *name)
{
        if (user == NULL || name == NULL) {
                return 0;
        }
        for (; *user && *name; user++, name++) {
                char a = *user, b = *name;

                if (a >= 'A' && a <= 'Z') {
                        a += 'a' - 'A';
                }
                if (b >= 'A' && b <= 'Z') {
                        b += 'a' - 'A';
                }
                if (a != b) {
                        return 0;
                }
        }
        return *user == *name;
}
#endif /* !defined(_XBOX) && !defined(_IOP) &&  ... */

void smb2_set_password_from_file(struct smb2_context *smb2)
{
#if !defined(_XBOX) && !defined(_IOP) && !defined(__amigaos4__) && !defined(__AMIGA__) && !defined(__AROS__)
        char *name = NULL;
        FILE *fh;
        char buf[256];
        char *domain, *user, *password;
        int finished;

#ifdef _MSC_UWP
/* GetEnvironmentVariable is not available for UWP up to 10.0.16299 SDK */
#if defined(NTDDI_WIN10_RS3) && (NTDDI_VERSION >= NTDDI_WIN10_RS3)
        uint32_t name_len = GetEnvironmentVariableA("NTLM_USER_FILE", NULL, 0);
        if (name_len > 0) {
                name = (char*)malloc(name_len + 1);
                if (name == NULL) {
                        return;
                }
                GetEnvironmentVariableA("NTLM_USER_FILE", name, name_len);
        }
#endif
#else
        name = getenv("NTLM_USER_FILE");
#endif
        if (name == NULL || smb2->user == NULL) {
#ifdef _MSC_UWP
                free(name);
#endif
                return;
        }
        fh = fopen(name, "r");
#ifdef _MSC_UWP
        free(name);
#endif
        if (!fh) {
            return;
        }

        smb2_set_password(smb2, NULL);

        /* Match on domain if available, else match on server name */
        while (!feof(fh)) {
                if (fgets(buf, 256, fh) == NULL) {
                        break;
                }
                buf[255] = 0;
                finished = 0;
                while (!finished) {
                        switch (buf[strlen(buf) - 1]) {
                        case '\n':
                                buf[strlen(buf) - 1] = 0;
                        default:
                                finished = 1;
                        }
                        if (strlen(buf) == 0) {
                                break;
                        }
                }
                if (buf[0] == 0) {
                        break;
                }
                domain = buf;
                user = strchr(domain, ':');
                if (user == NULL) {
                        continue;
                }
                *user++ = 0;
                password = strchr(user, ':');                
                if (password == NULL) {
                        continue;
                }
                *password++ = 0;

                /* The line only holds the password of the user it names */
                if (!user_matches(smb2->user, user)) {
                        continue;
                }
                if (domain[0] && smb2->domain && !strcmp(smb2->domain, domain)) {
                        smb2_set_password(smb2, password);
                        fclose(fh);
                        return;
                }
                if (domain[0] && server_host_matches(smb2->server, domain)) {
                        smb2_set_password(smb2, password);
                        fclose(fh);
                        return;
                }
                if (!domain[0]) {
                        /* wildcard. grab this as default but continue looking for a better match */
                        smb2_set_password(smb2, password);
                }
        }
        fclose(fh);
#endif /* !defined(_XBOX) && !defined(_IOP) &&  ... */
}

void smb2_set_user(struct smb2_context *smb2, const char *user)
{
        if (smb2->user) {
                free(discard_const(smb2->user));
                smb2->user = NULL;
        }
        if (user == NULL) {
                return;
        }
        smb2->user = strdup(user);
        smb2_set_password_from_file(smb2);
}

const char *smb2_get_user(struct smb2_context *smb2)
{
        if (smb2 && smb2->user) {
                return smb2->user;
        }
        return NULL;
}

const char *smb2_get_local_user(struct smb2_context *smb2)
{
        if (smb2 && smb2->local_user) {
                return smb2->local_user;
        }
        return NULL;
}

const char *smb2_get_workstation(struct smb2_context *smb2)
{
        if (smb2 && smb2->workstation) {
                return smb2->workstation;
        }
        return NULL;
}

void smb2_set_password(struct smb2_context *smb2, const char *password)
{
        if (smb2->password) {
                free(discard_const(smb2->password));
                smb2->password = NULL;
        }
        if (password == NULL) {
                return;
        }
        smb2->password = strdup(password);
}

void smb2_set_domain(struct smb2_context *smb2, const char *domain)
{
        if (smb2->domain) {
                free(discard_const(smb2->domain));
                smb2->domain = NULL;
        }
        if (domain == NULL) {
                return;
        }
        smb2->domain = strdup(domain);
        smb2_set_password_from_file(smb2);
}

const char *smb2_get_domain(struct smb2_context *smb2)
{
        if (smb2 && smb2->domain) {
                return smb2->domain;
        }
        return NULL;
}

void smb2_set_workstation(struct smb2_context *smb2, const char *workstation)
{
        if (smb2->workstation) {
                free(discard_const(smb2->workstation));
                smb2->workstation = NULL;
        }
        if (workstation == NULL) {
                return;
        }
        smb2->workstation = strdup(workstation);
}

void smb2_set_opaque(struct smb2_context *smb2, void *opaque)
{
        smb2->opaque = opaque;
}

void *smb2_get_opaque(struct smb2_context *smb2)
{
        return smb2->opaque;
}

void smb2_set_seal(struct smb2_context *smb2, int val)
{
        smb2->seal = val ? 1 : 0;
        smb2->seal_requested = val ? SMB2_SEAL_MUST : SMB2_SEAL_NONE;
}

void smb2_set_sign(struct smb2_context *smb2, int val)
{
        smb2->sign = val ? 1 : 0;
        smb2->sign_requested = val ? 1 : 0;
}

void smb2_set_authentication(struct smb2_context *smb2, int val)
{
        smb2->sec = (enum smb2_sec)val;
        smb2->anonymous_requested = smb2->sec == SMB2_SEC_NONE;
        if (smb2->sec == SMB2_SEC_IAKERB) {
                /* Same password path as sec=iakerb in the URL. */
                smb2->use_cached_creds = 1;
        }
}

void smb2_set_timeout(struct smb2_context *smb2, int seconds)
{
        smb2->timeout = seconds;
}

void smb2_set_version(struct smb2_context *smb2,
                      enum smb2_negotiate_version version)
{
        smb2->version = version;
}

void smb2_get_libsmb2Version(struct smb2_libversion *smb2_ver)
{
        smb2_ver->major_version = LIBSMB2_MAJOR_VERSION;
        smb2_ver->minor_version = LIBSMB2_MINOR_VERSION;
        smb2_ver->patch_version = LIBSMB2_PATCH_VERSION;
}

void smb2_set_passthrough(struct smb2_context *smb2,
                      int passthrough)
{
        smb2->passthrough = passthrough;
}

void smb2_get_passthrough(struct smb2_context *smb2,
                      int *passthrough)
{
        *passthrough = smb2->passthrough;
}

void smb2_set_oplock_or_lease_break_callback(struct smb2_context *smb2,
                    smb2_oplock_or_lease_break_cb cb)
{
        smb2->oplock_or_lease_break_cb = cb;
}

#ifdef HAVE_LIBKRB5
int smb2_delegate_credentials(struct smb2_context *in, struct smb2_context *out)
{
        if (in && out && in->cred_handle) {
                out->cred_handle = in->cred_handle;
                in->cred_handle = NULL;
                return 0;
        } else {
                return -1;
        }
}
#else
int smb2_delegate_credentials(struct smb2_context *in, struct smb2_context *out)
{
        return -1;
}
#endif

