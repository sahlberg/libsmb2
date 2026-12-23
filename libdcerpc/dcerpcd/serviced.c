/* -*-  mode:c; tab-width:8; c-basic-offset:8; indent-tabs-mode:nil;  -*- */
/*
 * Generic external DCE/RPC service for dcerpcd.
 *
 * Connects to dcerpcd's control Unix domain socket and registers a named
 * pipe; dcerpcd then forwards the pipe's traffic (dcerpcd_proto.h) and
 * the DCE/RPC is all here: libdcerpc's server runtime (<dcerpc/server.h>)
 * does BIND, fragments and NDR32/NDR64 in either byte order, and calls
 * the IDL-generated stubs. Each client open of the pipe is its own
 * dcerpc_server_pipe.
 *
 * Built once per service with -DSERVICE=<name> (an identifier):
 *   - alone, the pipe serves the one interface <name>, on the pipe its
 *     IDL names (<name>_PIPE_NAME);
 *   - with -DSERVICE_INTERFACES='X(lsa) X(dssetup)', the pipe <name>
 *     (or -DSERVICE_PIPE_NAME='"..."') serves all of those interfaces.
 * Each X(i) links i_interface, i_endpoints and i_procs from the coder and
 * i_stubs from the stubs .c.
 *
 * If the IDL of an interface has a ncacn_ip_tcp endpoint, the service also
 * listens on a TCP port and serves that interface there, as DCE/RPC without
 * SMB2. dcerpcd is told the port, for its endpoint mapper, but does not see
 * the traffic. All such interfaces of a service share the one port: the one
 * in the IDL, or any free port if it has none ("ncacn_ip_tcp:").
 *
 * With -DSERVICE_INIT=<fn>, int fn(const char *config, struct
 * service_options *opts) is called before registering, with the -c argument
 * or NULL, and can set options (serviced.h); if it fails the service does
 * not start.
 *
 * When the service runs as root, a client's DCE/RPC runs under its euid
 * (seteuid around each write; guest runs as nobody).
 * A TCP client that authenticates with Kerberos is the local user of the
 * same name, one that does not is nobody if the service allows that (see
 * serviced.h).
 * If the IDL of an interface has a ncacn_onc_xdr endpoint and a program number,
 * the service is also an ONC RPC server, on another TCP port (onc.c), and
 * registers that with the portmapper of this host until it exits. These
 * clients do not authenticate and are all nobody.
 * Non-root services skip switching and run stubs as themselves.
 */
/*
   Copyright (C) 2026 by Ronnie Sahlberg <ronniesahlberg@gmail.com>

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/

#ifndef SERVICE
#error "SERVICE must be defined as an identifier (e.g. -DSERVICE=srvsvc)"
#endif

/* Token paste / stringify (double expansion so SERVICE is expanded first). */
#define SERVICE_PASTE2(a, b) a##b
#define SERVICE_PASTE(a, b)  SERVICE_PASTE2(a, b)
#define SERVICE_STR2(x)      #x
#define SERVICE_STR(x)       SERVICE_STR2(x)

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#include <dcerpc/dcerpc.h>
#include <dcerpc/server.h>

#include "dcerpcd_proto.h"
#include "onc.h"
#include "serviced.h"

#ifdef SERVICE_INTERFACES
#ifndef SERVICE_PIPE_NAME
#define SERVICE_PIPE_NAME    SERVICE_STR(SERVICE)
#endif
#ifndef SERVICE_ANNOTATION
#define SERVICE_ANNOTATION   SERVICE_PIPE_NAME
#endif
#else
/* One interface, named SERVICE, on the pipe its IDL names */
#define SERVICE_SERVER_H     SERVICE_STR(SERVICE_PASTE(SERVICE, _server.h))
#include SERVICE_SERVER_H
#define SERVICE_INTERFACES   X(SERVICE)
#ifndef SERVICE_PIPE_NAME
#define SERVICE_PIPE_NAME    SERVICE_PASTE(SERVICE, _PIPE_NAME)
#endif
#ifndef SERVICE_ANNOTATION
#define SERVICE_ANNOTATION   SERVICE_PASTE(SERVICE, _ANNOTATION)
#endif
#endif

/* Log name */
#define SERVICE_NAME         SERVICE_PIPE_NAME

/* What idlcomp generates for each interface: coders and the stub table */
#define X(i)                                                            \
        extern p_syntax_id_t SERVICE_PASTE(i, _interface);              \
        extern const char *const SERVICE_PASTE(i, _endpoints)[];        \
        extern const uint32_t SERVICE_PASTE(i, _program);               \
        extern struct dcerpc_procedure SERVICE_PASTE(i, _procs)[];      \
        extern struct dcerpc_stub SERVICE_PASTE(i, _stubs)[];
SERVICE_INTERFACES
#undef X

struct service_interface {
        const char *name;
        const p_syntax_id_t *iface;
        const char *const *endpoints;
        const uint32_t *program;
        const struct dcerpc_procedure *procs;
        const struct dcerpc_stub *stubs;
};

static const struct service_interface service_interfaces[] = {
#define X(i) { SERVICE_STR(i), &SERVICE_PASTE(i, _interface),           \
               SERVICE_PASTE(i, _endpoints),                            \
               &SERVICE_PASTE(i, _program),                             \
               SERVICE_PASTE(i, _procs), SERVICE_PASTE(i, _stubs) },
        SERVICE_INTERFACES
#undef X
        { NULL, NULL, NULL, NULL, NULL, NULL }
};

#ifdef SERVICE_INIT
int SERVICE_INIT(const char *config, struct service_options *opts);
#endif

static struct service_options options;

/* Must match DCERPCD_DEFAULT_SVC_SOCK in dcerpcd.h */
#define DCERPCD_DEFAULT_SVC_SOCK "/var/run/dcerpcd/dcerpcd.sock"

/* A client's open of the pipe */
struct service_pipe {
        struct service_pipe *next;
        uint32_t id;
        uint32_t session_id;
        int32_t uid;
        struct dcerpc_server_pipe *rpc;
};

static struct dcerpc_server *srv;
static struct service_pipe *pipes;

/* A client's TCP connection */
struct service_conn {
        struct service_conn *next;
        int fd;
        /* DCE/RPC, or ONC RPC if onc is set */
        struct dcerpc_server_pipe *rpc;
        struct onc_conn *onc;
        enum {
                CONN_NEW,               /* uid is not known yet */
                CONN_ALLOWED,
                CONN_DENIED
        } access;
        int32_t uid;
        /* being sent: out[out_pos..out_len) */
        size_t out_pos;
        size_t out_len;
        uint8_t out[0x10000];
};

#define MAX_CONNS 64

/* The interfaces served over TCP. NULL, -1 and 0 if there are none. */
static struct dcerpc_server *tcp_srv;
static int tcp_listen_fd = -1;
static uint16_t tcp_port;
/* The interfaces served over ONC RPC, ends with a NULL procs */
static struct onc_program onc_programs[sizeof(service_interfaces) /
                                       sizeof(service_interfaces[0])];
static int num_onc_programs;
static int onc_registered;      /* how many the portmapper knows */
static int onc_listen_fd = -1;
static uint16_t onc_port;
static struct service_conn *conns;
static int num_conns;

/*
 * Run the DCE/RPC of a client's write as the client.
 *
 * Only meaningful when the service runs as root (euid 0): switching to a
 * normal user and back requires root.  If we are not root, both enter and
 * leave are no-ops and the stubs run as the service's own credentials.
 *
 * Guest (DCERPCD_UID_GUEST / -1) runs as "nobody".  *saved_euid is always
 * set for leave_request_uid().
 */
static gid_t root_egid;
static gid_t *root_groups;
static int root_ngroups = -1;

static int
save_root_groups(void)
{
        int n;

        if (root_ngroups >= 0) {
                return 0;
        }
        n = getgroups(0, NULL);
        if (n < 0) {
                return -1;
        }
        root_groups = calloc(n ? n : 1, sizeof(gid_t));
        if (root_groups == NULL) {
                return -1;
        }
        n = getgroups(n, root_groups);
        if (n < 0) {
                return -1;
        }
        root_egid = getegid();
        root_ngroups = n;
        return 0;
}

static int
leave_request_uid(uid_t saved_euid)
{
        if (saved_euid != 0) {
                return 0;
        }
        if (geteuid() != 0 && seteuid(0) != 0) {
                return -1;
        }
        if (root_ngroups >= 0 &&
            (setegid(root_egid) != 0 ||
             setgroups(root_ngroups, root_groups) != 0)) {
                return -1;
        }
        return 0;
}

static int
enter_request_uid(int32_t uid, uid_t *saved_euid)
{
        struct passwd *pw;

        *saved_euid = geteuid();

        /* Non-root services cannot switch credentials and return. */
        if (*saved_euid != 0) {
                return 0;
        }
        if (uid == DCERPCD_UID_GUEST) {
                pw = getpwnam("nobody");
        } else if (uid < 0) {
                errno = EINVAL;
                return -1;
        } else if ((uid_t)uid == 0) {
                return 0;
        } else {
                pw = getpwuid((uid_t)uid);
        }
        if (pw == NULL) {
                errno = ENOENT;
                return -1;
        }
        if (save_root_groups() != 0) {
                return -1;
        }
        if (initgroups(pw->pw_name, pw->pw_gid) != 0 ||
            setegid(pw->pw_gid) != 0 ||
            seteuid(pw->pw_uid) != 0) {
                int err = errno;

                leave_request_uid(*saved_euid);
                errno = err;
                return -1;
        }
        return 0;
}

static volatile sig_atomic_t stop_flag;

static void
on_signal(int sig)
{
        (void)sig;
        stop_flag = 1;
}

static int
write_all(int fd, const void *buf, size_t len)
{
        const uint8_t *p = buf;

        while (len) {
                ssize_t n = write(fd, p, len);

                if (n < 0) {
                        if (errno == EINTR) {
                                continue;
                        }
                        return -1;
                }
                if (n == 0) {
                        return -1;
                }
                p += (size_t)n;
                len -= (size_t)n;
        }
        return 0;
}

static int
read_all(int fd, void *buf, size_t len)
{
        uint8_t *p = buf;

        while (len) {
                ssize_t n = read(fd, p, len);

                if (n < 0) {
                        if (errno == EINTR && !stop_flag) {
                                continue;
                        }
                        return -1;
                }
                if (n == 0) {
                        return -1; /* EOF */
                }
                p += (size_t)n;
                len -= (size_t)n;
        }
        return 0;
}

/*
 * The port of the interface's endpoint for this protocol, "ncacn_ip_tcp:" or
 * "ncacn_onc_xdr:": 0 for any port, or -1 if it does not have one.
 */
static int
endpoint_port(const struct service_interface *si, const char *protocol)
{
        size_t len = strlen(protocol);
        const char *const *ep;

        for (ep = si->endpoints; *ep; ep++) {
                if (!strncmp(*ep, protocol, len)) {
                        return (*ep)[len] == '[' ? atoi(*ep + len + 1) : 0;
                }
        }
        return -1;
}

/*
 * YAML registration for the control protocol documented in external.c:
 * the pipe, and the interfaces on it for dcerpcd's endpoint mapper.
 * Length prefix is little-endian uint32.
 */
static int
send_registration(int fd)
{
        char yaml[4096];
        const struct service_interface *si;
        size_t len;
        uint8_t hdr[4];

        len = (size_t)snprintf(yaml, sizeof(yaml),
                               "Service:\n"
                               "  pipe: %s\n"
                               "  annotation: %s\n"
                               "  interfaces:\n",
                               SERVICE_PIPE_NAME, SERVICE_ANNOTATION);
        for (si = service_interfaces; si->name && len < sizeof(yaml);
             si++) {
                const dcerpc_uuid_t *u = &si->iface->uuid;

                len += (size_t)snprintf(yaml + len, sizeof(yaml) - len,
                        "    - uuid: %08x-%04x-%04x-%02x%02x-"
                        "%02x%02x%02x%02x%02x%02x\n"
                        "      version: %u.%u\n",
                        u->v1, u->v2, u->v3, u->v4[0], u->v4[1],
                        u->v4[2], u->v4[3], u->v4[4], u->v4[5],
                        u->v4[6], u->v4[7],
                        si->iface->vers, si->iface->vers_minor);
                if (endpoint_port(si, "ncacn_ip_tcp:") >= 0 &&
                    len < sizeof(yaml)) {
                        len += (size_t)snprintf(yaml + len,
                                                sizeof(yaml) - len,
                                                "      tcp_port: %u\n",
                                                tcp_port);
                }
                if (endpoint_port(si, "ncacn_onc_xdr:") >= 0 &&
                    len < sizeof(yaml)) {
                        len += (size_t)snprintf(yaml + len,
                                                sizeof(yaml) - len,
                                                "      onc_program: %u\n"
                                                "      onc_port: %u\n",
                                                *si->program, onc_port);
                }
        }
        if (len >= sizeof(yaml)) {
                fprintf(stderr, SERVICE_NAME ": registration too large\n");
                return -1;
        }

        dcerpcd_put_le32(hdr, (uint32_t)len);
        if (write_all(fd, hdr, 4) != 0 ||
            write_all(fd, yaml, len) != 0) {
                fprintf(stderr, SERVICE_NAME ": write registration: %s\n",
                        strerror(errno));
                return -1;
        }
        return 0;
}

static int
read_reply(int fd)
{
        char buf[512];
        size_t total = 0;

        /*
         * Byte by byte: pipe messages follow the reply on the same
         * socket and must stay unread.
         */
        while (total < sizeof(buf) - 1) {
                ssize_t n = read(fd, buf + total, 1);

                if (n < 0) {
                        if (errno == EINTR) {
                                continue;
                        }
                        fprintf(stderr, SERVICE_NAME ": read reply: %s\n",
                                strerror(errno));
                        return -1;
                }
                if (n == 0) {
                        break;
                }
                if (buf[total++] == '\n') {
                        break;
                }
        }
        buf[total] = '\0';
        if (total == 0) {
                fprintf(stderr, SERVICE_NAME ": empty reply from dcerpcd\n");
                return -1;
        }
        fputs(buf, stdout);
        if (strncmp(buf, "OK", 2) != 0) {
                return -1;
        }
        return 0;
}

static int
send_msg(int fd, uint32_t type, uint32_t pipe_id, const uint8_t *data,
         uint32_t len)
{
        uint8_t hdr[DCERPCD_MSG_HDR_SIZE];

        dcerpcd_msg_hdr_encode(hdr, type, pipe_id, len);
        if (write_all(fd, hdr, sizeof(hdr)) != 0 ||
            (len && write_all(fd, data, len) != 0)) {
                fprintf(stderr, SERVICE_NAME ": write to dcerpcd: %s\n",
                        strerror(errno));
                return -1;
        }
        return 0;
}

static struct service_pipe **
pipe_find(uint32_t id)
{
        struct service_pipe **pp;

        for (pp = &pipes; *pp; pp = &(*pp)->next) {
                if ((*pp)->id == id) {
                        return pp;
                }
        }
        return NULL;
}

static void
pipe_destroy(struct service_pipe **pp)
{
        struct service_pipe *p = *pp;

        *pp = p->next;
        dcerpc_server_pipe_destroy(p->rpc);
        free(p);
}

/* A client opened the pipe: a DCE/RPC pipe of our endpoint for it */
static int
pipe_open(int fd, uint32_t id, const uint8_t *data, uint32_t len)
{
        struct service_pipe *p;

        if (len < DCERPCD_OPEN_SIZE || pipe_find(id)) {
                fprintf(stderr, SERVICE_NAME ": bad OPEN of pipe %u\n", id);
                return -1;
        }
        p = calloc(1, sizeof(*p));
        if (p == NULL) {
                return send_msg(fd, DCERPCD_MSG_CLOSE, id, NULL, 0);
        }
        p->id = id;
        p->session_id = dcerpcd_get_le32(data);
        p->uid = (int32_t)dcerpcd_get_le32(data + 4);
        p->rpc = dcerpc_server_pipe_create(srv, p);
        if (p->rpc == NULL) {
                free(p);
                return send_msg(fd, DCERPCD_MSG_CLOSE, id, NULL, 0);
        }
        p->next = pipes;
        pipes = p;
        printf(SERVICE_NAME ": open pipe=%u session=%u uid=%d user=%.*s\n",
               id, p->session_id, (int)p->uid,
               (int)(len - DCERPCD_OPEN_SIZE),
               (const char *)data + DCERPCD_OPEN_SIZE);
        return 0;
}

/* Send dcerpcd each DCE/RPC fragment the pipe has for the client */
static int
pipe_send_output(int fd, struct service_pipe *p)
{
        uint8_t *buf = NULL;
        size_t cap = 0;
        int rc = 0;

        while (rc == 0 && dcerpc_server_pipe_has_output(p->rpc)) {
                size_t len = 0;
                int more;

                do {
                        if (cap - len < 0x10000) {
                                uint8_t *nb = realloc(buf, cap + 0x10000);

                                if (nb == NULL) {
                                        free(buf);
                                        return -1;
                                }
                                buf = nb;
                                cap += 0x10000;
                        }
                        len += dcerpc_server_pipe_read(p->rpc, buf + len,
                                                       cap - len, &more);
                } while (more);
                rc = send_msg(fd, DCERPCD_MSG_OUTPUT, p->id, buf,
                              (uint32_t)len);
        }
        free(buf);
        return rc;
}

/*
 * Run the DCE/RPC a client wrote, whose stubs are called before
 * dcerpc_server_pipe_write() returns, and go back to being saved_euid.
 * Returns 0, 1 if the client can not be served, or -1 if the service can
 * not go on.
 */
static int
rpc_write(struct dcerpc_server_pipe *rpc, uid_t saved_euid,
          const uint8_t *data, size_t len)
{
        int rc;

        rc = dcerpc_server_pipe_write(rpc, data, len);
        if (leave_request_uid(saved_euid) != 0) {
                fprintf(stderr, SERVICE_NAME ": CRITICAL: failed to restore "
                        "euid %u: %s\n", (unsigned)saved_euid,
                        strerror(errno));
                return -1;
        }
        if (rc) {
                fprintf(stderr, SERVICE_NAME ": client did not send "
                        "DCE/RPC\n");
                return 1;
        }
        return 0;
}

/* The client wrote to the pipe: serve it as that client */
static int
pipe_write(int fd, uint32_t id, const uint8_t *data, uint32_t len)
{
        struct service_pipe **pp = pipe_find(id);
        uid_t saved_euid;
        int rc;

        if (pp == NULL) {
                return 0; /* we closed it meanwhile */
        }
        if (enter_request_uid((*pp)->uid, &saved_euid) != 0) {
                fprintf(stderr, SERVICE_NAME ": seteuid(%d) failed: %s\n",
                        (int)(*pp)->uid, strerror(errno));
                pipe_destroy(pp);
                return send_msg(fd, DCERPCD_MSG_CLOSE, id, NULL, 0);
        }
        rc = rpc_write((*pp)->rpc, saved_euid, data, len);
        if (rc < 0) {
                return -1;
        }
        if (rc) {
                fprintf(stderr, SERVICE_NAME ": closing pipe=%u\n", id);
                pipe_destroy(pp);
                return send_msg(fd, DCERPCD_MSG_CLOSE, id, NULL, 0);
        }
        return pipe_send_output(fd, *pp);
}

/*
 * Read and handle one message from dcerpcd.
 * Returns 0 on success, -1 on EOF/error.
 */
static int
handle_one_message(int fd)
{
        uint8_t hbuf[DCERPCD_MSG_HDR_SIZE];
        struct dcerpcd_msg_hdr hdr;
        struct service_pipe **pp;
        uint8_t *data = NULL;
        int rc = 0;

        if (read_all(fd, hbuf, sizeof(hbuf)) != 0) {
                return -1;
        }
        if (dcerpcd_msg_hdr_decode(hbuf, &hdr)) {
                fprintf(stderr, SERVICE_NAME ": bad message from dcerpcd\n");
                return -1;
        }
        if (hdr.len) {
                data = malloc(hdr.len);
                if (data == NULL) {
                        fprintf(stderr, SERVICE_NAME ": out of memory\n");
                        return -1;
                }
                if (read_all(fd, data, hdr.len) != 0) {
                        free(data);
                        return -1;
                }
        }

        switch (hdr.type) {
        case DCERPCD_MSG_OPEN:
                rc = pipe_open(fd, hdr.pipe_id, data, hdr.len);
                break;
        case DCERPCD_MSG_WRITE:
                rc = pipe_write(fd, hdr.pipe_id, data, hdr.len);
                break;
        case DCERPCD_MSG_CLOSE:
                pp = pipe_find(hdr.pipe_id);
                if (pp) {
                        printf(SERVICE_NAME ": close pipe=%u\n", hdr.pipe_id);
                        pipe_destroy(pp);
                }
                break;
        default:
                fprintf(stderr, SERVICE_NAME ": unexpected message type %u\n",
                        hdr.type);
                rc = -1;
                break;
        }
        free(data);
        return rc;
}

/* ------------------------------------------------------------------ */
/* DCE/RPC and ONC RPC over TCP                                        */
/* ------------------------------------------------------------------ */

/*
 * Listen on port, or any if it is 0, for IPv6 and IPv4. Returns the socket
 * and in *bound the port.
 */
static int
tcp_listen(int port, uint16_t *bound)
{
        struct sockaddr_in6 in6;
        struct sockaddr_in in;
        struct sockaddr_storage ss;
        socklen_t len = sizeof(ss);
        int off = 0, on = 1;
        int fd;

        memset(&in6, 0, sizeof(in6));
        in6.sin6_family = AF_INET6;
        in6.sin6_addr = in6addr_any;
        in6.sin6_port = htons((uint16_t)port);
        fd = socket(AF_INET6, SOCK_STREAM, 0);
        if (fd >= 0) {
                setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on,
                           sizeof(on));
                if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off,
                               sizeof(off)) != 0 ||
                    bind(fd, (struct sockaddr *)&in6,
                         sizeof(in6)) != 0) {
                        close(fd);
                        fd = -1;
                }
        }
        if (fd < 0) {
                /* no IPv6 on this host */
                memset(&in, 0, sizeof(in));
                in.sin_family = AF_INET;
                in.sin_addr.s_addr = htonl(INADDR_ANY);
                in.sin_port = htons((uint16_t)port);
                fd = socket(AF_INET, SOCK_STREAM, 0);
                if (fd < 0) {
                        return -1;
                }
                setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on,
                           sizeof(on));
                if (bind(fd, (struct sockaddr *)&in,
                         sizeof(in)) != 0) {
                        goto fail;
                }
        }
        if (listen(fd, 16) != 0 ||
            fcntl(fd, F_SETFL, O_NONBLOCK) != 0 ||
            getsockname(fd, (struct sockaddr *)&ss, &len) != 0) {
                goto fail;
        }
        *bound = ntohs(ss.ss_family == AF_INET6 ?
                       ((struct sockaddr_in6 *)&ss)->sin6_port :
                       ((struct sockaddr_in *)&ss)->sin_port);
        return fd;
 fail:
        close(fd);
        return -1;
}

/*
 * Who a TCP client is: the local user its Kerberos principal is, or nobody
 * without one. Returns -1 if it is not to be served.
 */
static int
conn_map_user(struct service_conn *c)
{
        const char *principal = dcerpc_server_pipe_get_principal(c->rpc);
        const char *user = dcerpc_server_pipe_get_local_user(c->rpc);
        struct passwd *pw;

        if (principal == NULL) {
                if (!options.allow_nobody) {
                        fprintf(stderr, SERVICE_NAME ": tcp fd=%d: denied, "
                                "it did not authenticate\n", c->fd);
                        return -1;
                }
                c->uid = DCERPCD_UID_GUEST;
                printf(SERVICE_NAME ": tcp fd=%d is nobody\n", c->fd);
                return 0;
        }
        pw = user ? getpwnam(user) : NULL;
        if (pw == NULL) {
                fprintf(stderr, SERVICE_NAME ": tcp fd=%d: denied, %s is not "
                        "a local user\n", c->fd, principal);
                return -1;
        }
        if (pw->pw_uid == 0) {
                fprintf(stderr, SERVICE_NAME ": tcp fd=%d: denied, %s would "
                        "be root\n", c->fd, principal);
                return -1;
        }
        c->uid = (int32_t)pw->pw_uid;
        printf(SERVICE_NAME ": tcp fd=%d is %s uid=%d (%s)\n", c->fd,
               pw->pw_name, (int)c->uid, principal);
        return 0;
}

/*
 * Before each call of a TCP client: become that client, if it is to be
 * served. rpc_write() goes back.
 */
static uint32_t
conn_authorize(struct dcerpc_server_pipe *rpc, void *private_data)
{
        struct service_conn *c = dcerpc_server_pipe_get_private(rpc);
        uid_t saved_euid;

        (void)private_data;
        if (c->access == CONN_NEW) {
                c->access = conn_map_user(c) ? CONN_DENIED : CONN_ALLOWED;
        }
        if (c->access == CONN_DENIED) {
                return DCERPC_FAULT_ACCESS_DENIED;
        }
        if (enter_request_uid(c->uid, &saved_euid) != 0) {
                fprintf(stderr, SERVICE_NAME ": seteuid(%d) failed: %s\n",
                        (int)c->uid, strerror(errno));
                return DCERPC_FAULT_ACCESS_DENIED;
        }
        return 0;
}

static void
conn_destroy(struct service_conn **cp)
{
        struct service_conn *c = *cp;

        printf(SERVICE_NAME ": close tcp fd=%d\n", c->fd);
        *cp = c->next;
        num_conns--;
        if (c->onc) {
                onc_conn_destroy(c->onc);
        } else {
                dcerpc_server_pipe_destroy(c->rpc);
        }
        close(c->fd);
        free(c);
}

static void
conn_accept(int listen_fd)
{
        struct sockaddr_storage ss;
        socklen_t len = sizeof(ss);
        struct service_conn *c;
        char host[NI_MAXHOST];
        int on = 1;
        int fd;

        fd = accept(listen_fd, (struct sockaddr *)&ss, &len);
        if (fd < 0) {
                return;
        }
        c = calloc(1, sizeof(*c));
        if (c == NULL) {
                close(fd);
                return;
        }
        c->fd = fd;
        if (fcntl(fd, F_SETFL, O_NONBLOCK) == 0) {
                if (listen_fd == onc_listen_fd) {
                        c->onc = onc_conn_create(onc_programs);
                } else {
                        c->rpc = dcerpc_server_pipe_create(tcp_srv, c);
                }
        }
        if (c->rpc == NULL && c->onc == NULL) {
                close(fd);
                free(c);
                return;
        }
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
        setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof(on));
        c->next = conns;
        conns = c;
        num_conns++;
        if (getnameinfo((struct sockaddr *)&ss, len, host, sizeof(host),
                        NULL, 0, NI_NUMERICHOST) != 0) {
                strcpy(host, "?");
        }
        printf(SERVICE_NAME ": open tcp fd=%d from %s%s\n", fd, host,
               c->onc ? " (ONC RPC)" : "");
}

/* Send what the socket takes. Returns -1 if the connection is broken. */
static int
conn_flush(struct service_conn *c)
{
        while (1) {
                ssize_t n;
                int more;

                if (c->out_pos == c->out_len) {
                        c->out_pos = 0;
                        c->out_len = c->onc ?
                                onc_conn_read(c->onc, c->out,
                                              sizeof(c->out)) :
                                dcerpc_server_pipe_read(c->rpc, c->out,
                                                        sizeof(c->out),
                                                        &more);
                        if (c->out_len == 0) {
                                return 0;
                        }
                }
                n = send(c->fd, c->out + c->out_pos, c->out_len - c->out_pos,
                         MSG_NOSIGNAL);
                if (n < 0) {
                        return errno == EAGAIN || errno == EWOULDBLOCK ||
                                errno == EINTR ? 0 : -1;
                }
                c->out_pos += (size_t)n;
        }
}

/* An ONC RPC client is always nobody. Returns as rpc_write() does. */
static int
onc_write(struct service_conn *c, const uint8_t *data, size_t len)
{
        uid_t saved_euid;
        int rc;

        if (enter_request_uid(DCERPCD_UID_GUEST, &saved_euid) != 0) {
                fprintf(stderr, SERVICE_NAME ": cannot be nobody: %s\n",
                        strerror(errno));
                return 1;
        }
        rc = onc_conn_write(c->onc, data, len, options.allow_nobody);
        if (leave_request_uid(saved_euid) != 0) {
                fprintf(stderr, SERVICE_NAME ": CRITICAL: failed to restore "
                        "euid %u: %s\n", (unsigned)saved_euid,
                        strerror(errno));
                return -1;
        }
        return rc ? 1 : 0;
}

/*
 * The connection is ready. A client that does not read its replies is not
 * read from either: see conn_events(). Returns as rpc_write() does.
 */
static int
conn_service(struct service_conn *c)
{
        uint8_t buf[0x10000];
        ssize_t n;
        int rc;

        if (c->out_pos == c->out_len) {
                n = recv(c->fd, buf, sizeof(buf), 0);
                if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK ||
                              errno == EINTR)) {
                        return 0;
                }
                if (n <= 0) {
                        return 1;
                }
                rc = c->onc ? onc_write(c, buf, (size_t)n) :
                        rpc_write(c->rpc, geteuid(), buf, (size_t)n);
                if (rc) {
                        return rc;
                }
        }
        return conn_flush(c) ? 1 : 0;
}

static short
conn_events(const struct service_conn *c)
{
        return c->out_pos < c->out_len ? POLLOUT : POLLIN;
}

/* Wait for dcerpcd and the TCP clients, and serve them */
static int
serve(int fd)
{
        struct pollfd pfd[3 + MAX_CONNS];
        struct service_conn *c, **cp;
        int i, rc;

        while (!stop_flag) {
                pfd[0].fd = fd;
                pfd[0].events = POLLIN;
                /* poll() ignores a negative fd */
                pfd[1].fd = num_conns < MAX_CONNS ? tcp_listen_fd : -1;
                pfd[1].events = POLLIN;
                pfd[2].fd = num_conns < MAX_CONNS ? onc_listen_fd : -1;
                pfd[2].events = POLLIN;
                for (i = 3, c = conns; c; i++, c = c->next) {
                        pfd[i].fd = c->fd;
                        pfd[i].events = conn_events(c);
                }
                if (poll(pfd, (nfds_t)i, -1) < 0) {
                        if (errno == EINTR) {
                                continue;
                        }
                        fprintf(stderr, SERVICE_NAME ": poll: %s\n",
                                strerror(errno));
                        return -1;
                }
                if (pfd[0].revents && handle_one_message(fd) != 0) {
                        if (!stop_flag) {
                                fprintf(stderr,
                                        SERVICE_NAME ": control connection "
                                        "closed or read error\n");
                        }
                        return -1;
                }
                for (i = 3, cp = &conns; *cp; i++) {
                        rc = pfd[i].revents ? conn_service(*cp) : 0;
                        if (rc < 0) {
                                return -1;
                        }
                        if (rc) {
                                conn_destroy(cp);
                        } else {
                                cp = &(*cp)->next;
                        }
                }
                /* last, as it adds to conns */
                if (pfd[1].revents) {
                        conn_accept(tcp_listen_fd);
                }
                if (pfd[2].revents && num_conns < MAX_CONNS) {
                        conn_accept(onc_listen_fd);
                }
        }
        return 0;
}

static void
usage(const char *prog)
{
        fprintf(stderr,
                "Usage: %s [-c config] [socket-path]\n"
                "Register \\pipe\\" SERVICE_PIPE_NAME " with dcerpcd and "
                "serve it. Interfaces with a\n"
                "ncacn_ip_tcp endpoint in their IDL are also served on a "
                "TCP port, and those with a ncacn_onc_xdr endpoint as an ONC "
                "RPC program,\nregistered with the local portmapper.\n"
#ifdef SERVICE_INIT
                "  -c config    the service's config file\n"
#endif
                "socket-path defaults to " DCERPCD_DEFAULT_SVC_SOCK "\n",
                prog);
        exit(1);
}

/* Our endpoint: every interface of the service on the one pipe */
static int
create_endpoint(void)
{
        const struct service_interface *si;

        srv = dcerpc_server_create(SERVICE_PIPE_NAME);
        if (srv == NULL) {
                return -1;
        }
        for (si = service_interfaces; si->name; si++) {
                if (dcerpc_server_add_interface(srv, si->iface, si->procs,
                                                si->stubs,
                                                DCERPC_SERVER_ALL_NDR)) {
                        fprintf(stderr, SERVICE_NAME ": cannot serve %s\n",
                                si->name);
                        return -1;
                }
                printf(SERVICE_NAME ": serving %s v%u.%u\n", si->name,
                       si->iface->vers, si->iface->vers_minor);
        }
        return 0;
}

static void
tcp_log(void *private_data, int level, const char *msg)
{
        (void)private_data;
        (void)level;
        fprintf(stderr, "%s\n", msg);
}

/* The TCP endpoint, if any interface has one */
static int
create_tcp_endpoint(void)
{
        const struct service_interface *si;
        int want = -1;

        for (si = service_interfaces; si->name; si++) {
                int port = endpoint_port(si, "ncacn_ip_tcp:");

                if (port < 0) {
                        continue;
                }
                if (port > 65535 || (port && want > 0 && port != want)) {
                        fprintf(stderr, SERVICE_NAME ": cannot serve %s on "
                                "TCP port %d\n", si->name, port);
                        return -1;
                }
                if (want <= 0) {
                        want = port;
                }
                if (tcp_srv == NULL) {
                        tcp_srv = dcerpc_server_create(SERVICE_PIPE_NAME);
                }
                if (tcp_srv == NULL ||
                    dcerpc_server_add_interface(tcp_srv, si->iface, si->procs,
                                                si->stubs,
                                                DCERPC_SERVER_ALL_NDR)) {
                        fprintf(stderr, SERVICE_NAME ": cannot serve %s over "
                                "TCP\n", si->name);
                        return -1;
                }
        }
        if (want < 0) {
                return 0;
        }
        tcp_listen_fd = tcp_listen(want, &tcp_port);
        if (tcp_listen_fd < 0) {
                fprintf(stderr, SERVICE_NAME ": listen on TCP port %d: %s\n",
                        want, strerror(errno));
                return -1;
        }
        dcerpc_server_set_tcp_port(tcp_srv, tcp_port);
        dcerpc_server_set_authorize(tcp_srv, conn_authorize, NULL);
        dcerpc_server_set_log(tcp_srv, DCERPC_SERVER_LOG_ERROR, tcp_log,
                              NULL);
        if (dcerpc_server_set_kerberos(tcp_srv) != 0) {
                fprintf(stderr, SERVICE_NAME ": no Kerberos: TCP clients "
                        "can not authenticate\n");
        }
        printf(SERVICE_NAME ": listening on TCP port %u\n", tcp_port);
        return 0;
}

/* The ONC RPC endpoint, if any interface has one */
static int
create_onc_endpoint(void)
{
        const struct service_interface *si;
        struct onc_program *p = onc_programs;
        int want = -1;

        for (si = service_interfaces; si->name; si++) {
                int port = endpoint_port(si, "ncacn_onc_xdr:");

                if (port < 0) {
                        continue;
                }
                if (*si->program == 0) {
                        fprintf(stderr, SERVICE_NAME ": %s has a "
                                "ncacn_onc_xdr endpoint but no program()\n",
                                si->name);
                        return -1;
                }
                if (port > 65535 || (port && want > 0 && port != want)) {
                        fprintf(stderr, SERVICE_NAME ": cannot serve %s on "
                                "ONC RPC port %d\n", si->name, port);
                        return -1;
                }
                if (want <= 0) {
                        want = port;
                }
                p->program = *si->program;
                p->version = si->iface->vers;
                p->procs = si->procs;
                p->stubs = si->stubs;
                p++;
                num_onc_programs++;
        }
        if (want < 0) {
                return 0;
        }
        onc_listen_fd = tcp_listen(want, &onc_port);
        if (onc_listen_fd < 0) {
                fprintf(stderr, SERVICE_NAME ": listen on ONC RPC port %d: "
                        "%s\n", want, strerror(errno));
                return -1;
        }
        printf(SERVICE_NAME ": listening on ONC RPC port %u\n", onc_port);
        return 0;
}

/* Not fatal: clients that know the port can do without the portmapper */
static void
register_onc_programs(void)
{
        const struct onc_program *p;
        struct sockaddr_storage ss;
        socklen_t len = sizeof(ss);
        const char *error;
        int ipv6;

        if (num_onc_programs == 0) {
                return;
        }
        ipv6 = getsockname(onc_listen_fd, (struct sockaddr *)&ss,
                           &len) == 0 && ss.ss_family == AF_INET6;
        for (; onc_registered < num_onc_programs; onc_registered++) {
                p = &onc_programs[onc_registered];
                if (onc_register(p->program, p->version, onc_port, ipv6,
                                 &error)) {
                        fprintf(stderr, SERVICE_NAME ": program %u version "
                                "%u is not in the portmapper: %s\n",
                                p->program, p->version, error);
                        return;
                }
                printf(SERVICE_NAME ": program %u version %u is in the "
                       "portmapper\n", p->program, p->version);
        }
}

static void
unregister_onc_programs(void)
{
        const struct onc_program *p;
        const char *error;

        while (onc_registered > 0) {
                p = &onc_programs[--onc_registered];
                if (onc_unregister(p->program, p->version, &error)) {
                        fprintf(stderr, SERVICE_NAME ": program %u version "
                                "%u is still in the portmapper: %s\n",
                                p->program, p->version, error);
                }
        }
}

int
main(int argc, char *argv[])
{
        const char *sock_path = DCERPCD_DEFAULT_SVC_SOCK;
        const char *config = NULL;
        struct sockaddr_un addr;
        int fd = -1;
        int rc = 1;
        int i;

        for (i = 1; i < argc; i++) {
                if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
                        usage(argv[0]);
                }
#ifdef SERVICE_INIT
                if (!strcmp(argv[i], "-c") || !strcmp(argv[i], "--config")) {
                        if (i + 1 >= argc) {
                                usage(argv[0]);
                        }
                        config = argv[++i];
                        continue;
                }
#endif
                if (argv[i][0] == '-' || i != argc - 1) {
                        usage(argv[0]);
                }
                sock_path = argv[i];
        }

#ifdef SERVICE_INIT
        /* the service cannot work if this fails: do not start */
        if (SERVICE_INIT(config, &options) != 0) {
                fprintf(stderr, SERVICE_NAME ": " SERVICE_STR(SERVICE_INIT)
                        " failed, not starting\n");
                return 1;
        }
#else
        (void)config;
#endif

        setvbuf(stdout, NULL, _IOLBF, 0);
        setvbuf(stderr, NULL, _IOLBF, 0);

        /* no SA_RESTART: a signal must end the wait for dcerpcd */
        {
                struct sigaction sa;

                memset(&sa, 0, sizeof(sa));
                sa.sa_handler = on_signal;
                sigemptyset(&sa.sa_mask);
                sigaction(SIGINT, &sa, NULL);
                sigaction(SIGTERM, &sa, NULL);
        }
        signal(SIGPIPE, SIG_IGN);

        if (create_endpoint() != 0 || create_tcp_endpoint() != 0 ||
            create_onc_endpoint() != 0) {
                goto out;
        }

        fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) {
                fprintf(stderr, SERVICE_NAME ": socket: %s\n",
                        strerror(errno));
                goto out;
        }

        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        if (strlen(sock_path) >= sizeof(addr.sun_path)) {
                fprintf(stderr, SERVICE_NAME ": socket path too long\n");
                goto out;
        }
        strncpy(addr.sun_path, sock_path, sizeof(addr.sun_path) - 1);

        if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
                fprintf(stderr, SERVICE_NAME ": connect %s: %s\n", sock_path,
                        strerror(errno));
                goto out;
        }

        if (send_registration(fd) != 0) {
                goto out;
        }
        if (read_reply(fd) != 0) {
                fprintf(stderr, SERVICE_NAME ": registration rejected\n");
                goto out;
        }

        printf(SERVICE_NAME ": registered \\pipe\\" SERVICE_PIPE_NAME
               " with dcerpcd on %s\n", sock_path);

        register_onc_programs();
        (void)serve(fd);
        printf(SERVICE_NAME ": shutting down\n");
        rc = 0;

out:
        unregister_onc_programs();
        while (pipes) {
                pipe_destroy(&pipes);
        }
        while (conns) {
                conn_destroy(&conns);
        }
        if (srv) {
                dcerpc_server_destroy(srv);
        }
        if (tcp_srv) {
                dcerpc_server_destroy(tcp_srv);
        }
        if (tcp_listen_fd >= 0) {
                close(tcp_listen_fd);
        }
        if (onc_listen_fd >= 0) {
                close(onc_listen_fd);
        }
        if (fd >= 0) {
                close(fd);
        }
        return rc;
}
