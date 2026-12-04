AC_INIT([libsmb2],[7.0.0],[ronniesahlberg@gmail.com])

AC_PREREQ([2.69])
AC_CONFIG_HEADERS([config.h])
AM_INIT_AUTOMAKE([-Wall foreign subdir-objects 1.11])
AC_CANONICAL_HOST
AC_CONFIG_MACRO_DIR([m4])

m4_ifdef([AM_PROG_AR], [AM_PROG_AR])

dnl  Do not add default CFLAGS in AC_PROG_CC
: ${CFLAGS=""}
AC_PROG_CC
LT_INIT

AM_PROG_CC_C_O

dnl  We always want 64 bit file offsets
CFLAGS="${CFLAGS} -D_FILE_OFFSET_BITS=64"

AC_ARG_ENABLE([examples],
              [AS_HELP_STRING([--enable-examples],
                              [Build example programs])])

AM_CONDITIONAL([ENABLE_EXAMPLES],
               [test "$enable_examples" = "yes"])

AC_ARG_WITH([libkrb5],
            [AS_HELP_STRING([--without-libkrb5],
                            [Do not link with libkrb5 and use builtin
                             NTLMSSP module for authentication instead.])])

dnl  Native Windows SDKs normally provide Winsock and CNG but no GSSAPI.
dnl  Honour an explicit --with-libkrb5 and use it by default if installed.
case $host in
  *mingw* | *wince*)
    AS_IF([test -z "$with_libkrb5"], [
        AC_CHECK_HEADER([gssapi/gssapi.h], [], [with_libkrb5=no])
    ])
    ;;
esac

AS_IF([test "x$with_libkrb5" != "xno"], [
    AC_DEFINE([HAVE_LIBKRB5], [1], [Whether we use gssapi_krb5 or not])
    AC_MSG_NOTICE([Build with gssapi_krb5 support])
    dnl  On Apple platforms we prefer the GSS.framework header, but it is
    dnl  not always present (e.g. older SDKs, or a Heimdal/MIT krb5 install
    dnl  from a package manager instead of Xcode). Fall back to the normal
    dnl  Unix gssapi/gssapi.h codepath whenever GSS/GSS.h is not available.
    AC_CHECK_HEADERS([GSS/GSS.h])
    AS_IF([test "x$ac_cv_header_GSS_GSS_h" = "xyes"], [
        dnl  When GSS.framework is what we compile against, link *only*
        dnl  the framework (and Kerberos.framework for the krb5_* API),
        dnl  never -lgssapi_krb5/-lkrb5. Those plain -l names are found
        dnl  by searching the whole library path, so on a system with a
        dnl  package manager (MacPorts, Homebrew, ...) they can just as
        dnl  easily resolve to a completely unrelated MIT/Heimdal krb5
        dnl  install as to Apple's own. That wouldn't just be untidy: it
        dnl  would run code compiled against GSS.framework's header (and
        dnl  gated on GSS.framework's specific limitations, e.g. no
        dnl  gss_set_neg_mechs, no s4u2self proxy credentials) against a
        dnl  *different* implementation that doesn't actually share those
        dnl  limitations. Frameworks are found via the framework search
        dnl  path, not -L, so this keeps header and implementation
        dnl  guaranteed to match, regardless of what else -L turns up.
        MAYBE_LIBKRB5="-framework GSS -framework Kerberos"
    ], [
        AC_CHECK_HEADERS([gssapi/gssapi.h], [], [
            AC_MSG_ERROR([You need gssapi development files to compile libsmb2.])
        ])
        dnl  -lgssapi_krb5 alone is not enough on a normal Unix/MIT krb5
        dnl  install: the gssapi_krb5 library only imports krb5_* symbols
        dnl  from libkrb5, it does not define them, so -no-undefined
        dnl  shared library links (and static links) fail unless libkrb5
        dnl  is linked explicitly. Only add -lkrb5 when it is actually
        dnl  there, so this is a no-op wherever the old
        dnl  -lgssapi_krb5-only link already worked (e.g. if a platform
        dnl  bundles the krb5_* symbols into gssapi_krb5 itself).
        AC_CHECK_LIB([krb5], [krb5_init_context],
            [MAYBE_LIBKRB5="-lgssapi_krb5 -lkrb5"],
            [MAYBE_LIBKRB5="-lgssapi_krb5"])
    ])
], [
    MAYBE_LIBKRB5=""
    AC_MSG_NOTICE([Build WITHOUT gssapi_krb5 support])
])

AC_ARG_WITH([lingering_TCP_sockets],
            [AS_HELP_STRING([--without-lingering-TCP-sockets],
                            [Do not allow TCP sockets to linger after closure.])])

AS_IF([test "x$with_lingering_TCP_sockets" != "xno"], [
    AC_DEFINE([CONFIGURE_OPTION_TCP_LINGER], [1], [Whether or not TCP sockets should be allowed to linger after closure])
    AC_MSG_NOTICE([Build with lingering TCP sockets])
], [
    AC_DEFINE([CONFIGURE_OPTION_TCP_LINGER], [0], [Whether or not TCP sockets should be allowed to linger after closure])
    AC_MSG_NOTICE([Build without lingering TCP sockets])
])

AC_SUBST([MAYBE_LIBKRB5])

AC_ARG_ENABLE([werror],
              [AS_HELP_STRING([--disable-werror],
              [Disables building with -Werror by default])])

AS_IF([test "$GCC" = "yes"], [
    WARN_CFLAGS="-Wall -Wshadow -Wno-write-strings -Wstrict-prototypes -Wpointer-arith -Wcast-align -Wno-strict-aliasing"
    AS_IF([test "$enable_werror" != "no"], [
        WARN_CFLAGS="${WARN_CFLAGS} -Werror"
    ])
])
AC_SUBST([WARN_CFLAGS])

LIBSOCKET=
SYS=

case $host in
  *solaris*)
    LIBSOCKET="-lsocket -lnsl"
    AC_CHECK_LIB([socket], [main], , [AC_MSG_ERROR([Can not find required library])])
    AC_CHECK_LIB([nsl],    [main], , [AC_MSG_ERROR([Can not find required library])])
    ;;
  *mingw32* | *cygwin* | *wince* | *mingwce*)
    LIBSOCKET='-lws2_32'
    case $host in
      *mingw32*)
        AC_DEFINE([NEED_GETLOGIN_R], [1], [Provide getlogin_r on Windows])
        dnl  The 32-bit import name includes the stdcall argument size.
        dnl  Compile against the SDK prototype instead of AC_CHECK_LIB's
        dnl  argument-less declaration.
        LIBSOCKET="$LIBSOCKET -lbcrypt"
        smb2_saved_LIBS=$LIBS
        LIBS="$LIBSOCKET $LIBS"
        AC_MSG_CHECKING([for Windows CNG BCryptGenRandom])
        AC_LINK_IFELSE([AC_LANG_PROGRAM([[
#include <windows.h>
#include <bcrypt.h>
        ]], [[
          UCHAR byte;
          return BCryptGenRandom(NULL, &byte, sizeof(byte),
                                 BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        ]])], [AC_MSG_RESULT([yes])],
              [AC_MSG_FAILURE([Windows CNG (bcrypt) is required])])
        LIBS=$smb2_saved_LIBS
        ;;
    esac
    SYS=mingw32
    ;;
  *)
    ;;
esac
AM_CONDITIONAL([HAVE_WIN32], [test "${SYS}" = "mingw32"])
case $host in
  *mingw* | *wince*) build_posix_utils=no ;;
  *) build_posix_utils=yes ;;
esac
AM_CONDITIONAL([BUILD_POSIX_UTILS], [test "$build_posix_utils" = yes])
dnl  libdcerpc (full DCE/RPC) is a separate project in the libdcerpc/
dnl  subdirectory with its own configure, version and releases. It is
dnl  Linux and FreeBSD only for now, and can never be built on Windows since its
dnl  symbols collide with Microsoft RPC. When enabled, it is configured
dnl  against this uninstalled libsmb2. A libsmb2 tree without the libdcerpc/
dnl  directory builds without it.
AC_ARG_ENABLE([libdcerpc],
              [AS_HELP_STRING([--disable-libdcerpc],
                              [Do not build libdcerpc (Linux and FreeBSD only)])])

AS_IF([test ! -d "$srcdir/libdcerpc"], [
    AS_IF([test "x$enable_libdcerpc" = "xyes"], [
        AC_MSG_ERROR([--enable-libdcerpc given but there is no libdcerpc/ directory])
    ])
    enable_libdcerpc=no
])
case $host in
  *linux*|*freebsd*)
    ;;
  *)
    AS_IF([test "x$enable_libdcerpc" = "xyes"], [
        AC_MSG_ERROR([libdcerpc is only supported on Linux and FreeBSD])
    ])
    enable_libdcerpc=no
    ;;
esac
AS_IF([test "x$enable_libdcerpc" != "xno"], [
    AC_MSG_NOTICE([Build libdcerpc (full DCE/RPC interfaces)])
    smb2_abs_srcdir=`cd "$srcdir" && pwd`
    ac_configure_args="$ac_configure_args 'LIBSMB2_CFLAGS=-I$smb2_abs_srcdir/include' 'LIBSMB2_LIBS=$ac_pwd/lib/libsmb2.la'"
    AC_CONFIG_SUBDIRS([libdcerpc])
    LIBDCERPC_SUBDIR=libdcerpc
], [
    AC_MSG_NOTICE([libdcerpc disabled])
    LIBDCERPC_SUBDIR=
])
dnl  Substituted rather than set under an automake conditional: automake
dnl  insists that every directory named in Makefile.am exists.
AC_SUBST([LIBDCERPC_SUBDIR])

dnl  SMB2 over QUIC (the "quic" URL argument) uses the Linux kernel QUIC module
dnl  for the transport and libquic (on top of gnutls) for the TLS 1.3
dnl  handshake, so it is Linux only. Built in when libquic is found.
AC_ARG_WITH([libquic],
            [AS_HELP_STRING([--without-libquic],
                            [Do not build SMB2 over QUIC support (Linux only)])])
MAYBE_LIBQUIC=""
case $host in
  *linux*)
    AS_IF([test "x$with_libquic" != "xno"], [
        AC_CHECK_HEADER([netinet/quic.h], [
            AC_CHECK_LIB([quic], [quic_handshake_step], [
                AC_DEFINE([HAVE_LIBQUIC], [1], [Whether we have libquic for SMB2 over QUIC])
                MAYBE_LIBQUIC="-lquic -lgnutls"
            ], [], [-lgnutls])
        ])
    ])
    ;;
esac
AS_IF([test "x$with_libquic" = "xyes" && test "x$MAYBE_LIBQUIC" = "x"], [
    AC_MSG_ERROR([libquic not found, or not on Linux])
])
AS_IF([test "x$MAYBE_LIBQUIC" != "x"], [
    AC_MSG_NOTICE([Build with SMB2 over QUIC support])
], [
    AC_MSG_NOTICE([Build WITHOUT SMB2 over QUIC support])
])
AC_SUBST([MAYBE_LIBQUIC])

dnl  SMB2 over SMB Direct (the "rdma" URL argument) uses librdmacm and
dnl  libibverbs from rdma-core, Linux only. Built in when they are found.
AC_ARG_WITH([librdmacm],
            [AS_HELP_STRING([--without-librdmacm],
                            [Do not build SMB Direct (RDMA) support (Linux only)])])
MAYBE_LIBRDMACM=""
case $host in
  *linux*)
    AS_IF([test "x$with_librdmacm" != "xno"], [
        AC_CHECK_HEADERS([rdma/rdma_cma.h infiniband/verbs.h], [], [have_rdma_headers=no])
        AS_IF([test "x$have_rdma_headers" != "xno"], [
            AC_CHECK_LIB([rdmacm], [rdma_create_id], [
                AC_CHECK_LIB([ibverbs], [ibv_alloc_pd], [
                    AC_DEFINE([HAVE_LIBRDMACM], [1], [Whether we have librdmacm for SMB Direct])
                    MAYBE_LIBRDMACM="-lrdmacm -libverbs"
                ])
            ])
        ])
    ])
    ;;
esac
AS_IF([test "x$with_librdmacm" = "xyes" && test "x$MAYBE_LIBRDMACM" = "x"], [
    AC_MSG_ERROR([librdmacm/libibverbs not found, or not on Linux])
])
AS_IF([test "x$MAYBE_LIBRDMACM" != "x"], [
    AC_MSG_NOTICE([Build with SMB Direct support])
], [
    AC_MSG_NOTICE([Build WITHOUT SMB Direct support])
])
AC_SUBST([MAYBE_LIBRDMACM])

AC_ARG_WITH([openssl],
            [AS_HELP_STRING([--with-openssl],
                            [Use OpenSSL 3 libcrypto for signing and encryption (default: no)])])
MAYBE_LIBCRYPTO=""
AS_IF([test "x$with_openssl" = "xyes"], [
    AC_CHECK_HEADER([openssl/core_names.h], [
        AC_CHECK_LIB([crypto], [EVP_MAC_fetch], [
            AC_DEFINE([HAVE_OPENSSL], [1], [Whether we use OpenSSL's libcrypto])
            MAYBE_LIBCRYPTO="-lcrypto"
        ])
    ])
    AS_IF([test "x$MAYBE_LIBCRYPTO" = "x"], [
        AC_MSG_ERROR([OpenSSL 3.0 or later libcrypto not found])
    ])
    AC_MSG_NOTICE([Build with OpenSSL])
], [
    AC_MSG_NOTICE([Build WITHOUT OpenSSL])
])
AC_SUBST([SMB2_PC_PRIVATE_LIBS], ["$MAYBE_LIBKRB5 $MAYBE_LIBQUIC $MAYBE_LIBRDMACM $MAYBE_LIBCRYPTO $LIBSOCKET"])
AC_SUBST([MAYBE_LIBCRYPTO])
AC_SUBST([LIBSOCKET])

dnl  Some of the Unix test helpers use dlsym. The core has no libdl dependency.
AC_SEARCH_LIBS([dlsym], [dl])

dnl  CommonCrypto.framework is not always reachable on Apple platforms
dnl  (e.g. a toolchain that doesn't see Apple's framework headers at
dnl  all). Check for CommonCryptor.h, the header that actually declares
dnl  the Cryptor API aes_apple.c uses (unlike the CommonCrypto.h
dnl  umbrella header, which only exists from the 10.9 SDK onward,
dnl  CommonCryptor.h has shipped since CommonCrypto was introduced in
dnl  the 10.5 SDK). aes.c falls back to the portable reference AES
dnl  implementation when it is missing.
AC_CHECK_HEADERS([CommonCrypto/CommonCryptor.h])

dnl  Check for poll.h
AC_CHECK_HEADERS([poll.h])

dnl  Check for sys/poll.h
AC_CHECK_HEADERS([sys/poll.h])

dnl  Check for unistd.h
AC_CHECK_HEADERS([unistd.h])

dnl  Check for sys/unistd.h
AC_CHECK_HEADERS([sys/unistd.h])

dnl  Check for netdb.h
AC_CHECK_HEADERS([netdb.h])

dnl  Check for sys/ioctl.h
AC_CHECK_HEADERS([sys/ioctl.h])

dnl  Check for sys/socket.h
AC_CHECK_HEADERS([sys/socket.h])

dnl  Check for sys/uio.h
AC_CHECK_HEADERS([sys/uio.h])

dnl  Check for sys/_iovec.h
AC_CHECK_HEADERS([sys/_iovec.h])

dnl  Check for netinet/tcp.h
AC_CHECK_HEADERS([netinet/tcp.h])

dnl  Check for netinet/in.h
AC_CHECK_HEADERS([netinet/in.h])

dnl  Check for arpa/inet.h
AC_CHECK_HEADERS([arpa/inet.h])

dnl  Check for time.h
AC_CHECK_HEADERS([time.h])

dnl  Check for sys/time.h
AC_CHECK_HEADERS([sys/time.h])

dnl  Check for strings.h
AC_CHECK_HEADERS([strings.h])

dnl  Check for fcntl.h
AC_CHECK_HEADERS([fcntl.h])

dnl  Check for sys/fcntl.h
AC_CHECK_HEADERS([sys/fcntl.h])

dnl  Check for errno.h
AC_CHECK_HEADERS([errno.h])

dnl  Check for sys/errno.h
AC_CHECK_HEADERS([sys/errno.h])

dnl  Check for a cryptographically strong source of random bytes.
dnl  The NTLMv2 client challenge, the SMB 3.1.1 preauth salt and the
dnl  AES-CCM nonce all need to be unpredictable. Not every platform we
dnl  build for has such a source, so all of these are optional and
dnl  applications on other ports can register a cryptographic random provider.
AC_CHECK_HEADERS([sys/random.h])
AC_CHECK_FUNCS([arc4random_buf getrandom])

AC_CACHE_CHECK([for /dev/urandom], [smb2_cv_dev_urandom], [
    AS_IF([test -r /dev/urandom],
          [smb2_cv_dev_urandom=yes],
          [smb2_cv_dev_urandom=no])
])
AS_IF([test "x$smb2_cv_dev_urandom" = xyes], [
    AC_DEFINE([HAVE_DEV_URANDOM], [1], [Whether /dev/urandom can be read])
])

dnl  Check if sockaddr data struct includes a "sa_len"
AC_CHECK_MEMBER([struct sockaddr.sa_len], [
    AC_DEFINE([HAVE_SOCKADDR_LEN], [1], [Whether sockaddr struct has sa_len])
], [], [
#include <sys/types.h>
#include <sys/socket.h>
])

dnl  Check if sockaddr_storage struct includes a "ss_family"
AC_CHECK_MEMBER([struct sockaddr_storage.ss_family], [
    AC_DEFINE([HAVE_SOCKADDR_STORAGE], [1], [Whether we have sockaddr_Storage])
], [], [
#include <sys/types.h>
#include <sys/socket.h>
])

dnl  Check if sockaddr_storage struct includes a "l_linger"
AC_CHECK_MEMBER([struct linger.l_linger], [
    AC_DEFINE([HAVE_LINGER], [1], [Whether we have linger])
], [], [
#include <sys/types.h>
#include <sys/socket.h>
])

dnl  Output
AC_CONFIG_FILES([
    Makefile
    examples/Makefile
    include/Makefile
    lib/Makefile
    tests/Makefile
    utils/Makefile
])

AC_CONFIG_FILES([libsmb2.pc])
AC_OUTPUT
