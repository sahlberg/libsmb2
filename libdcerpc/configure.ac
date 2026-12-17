AC_INIT([libdcerpc],[1.0.0],[ronniesahlberg@gmail.com])

AC_PREREQ([2.69])
AC_CONFIG_SRCDIR([dcerpc.c])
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

dnl  Match libsmb2: we always want 64 bit file offsets
CFLAGS="${CFLAGS} -D_FILE_OFFSET_BITS=64"

dnl  libdcerpc is Linux and FreeBSD only for now. It can never be built on
dnl  Windows since its symbols collide with Microsoft RPC.
case $host in
  *linux*|*freebsd*)
    ;;
  *)
    AC_MSG_ERROR([libdcerpc is only supported on Linux and FreeBSD])
    ;;
esac

dnl  libdcerpc uses libsmb2 as its transport. When built as part of the
dnl  libsmb2 tree the parent configure passes LIBSMB2_CFLAGS and
dnl  LIBSMB2_LIBS pointing at the uninstalled libsmb2, which makes
dnl  PKG_CHECK_MODULES skip the pkg-config lookup.
dnl  The srvsvc coders are generated from IDL by idlcomp.py.
AC_PATH_PROG([PYTHON3], [python3])
AS_IF([test -z "$PYTHON3"], [
    AC_MSG_ERROR([python3 is required to generate the IDL coders])
])

dnl  --without-libsmb2 builds without named pipes, and with no dependency
dnl  on libsmb2 at all: the coders, the server runtime and the TCP
dnl  transport. The utilities and the examples need libsmb2 and are not
dnl  built.
AC_ARG_WITH([libsmb2],
            [AS_HELP_STRING([--without-libsmb2],
                            [Build without the libsmb2 transport for named pipes])],
            [], [with_libsmb2=yes])

PKG_PROG_PKG_CONFIG
AS_IF([test "x$with_libsmb2" != "xno"], [
    PKG_CHECK_MODULES([LIBSMB2], [libsmb2 >= 7.0.0])
    AC_DEFINE([HAVE_LIBSMB2], [1], [Build the libsmb2 transport])
    LIBDCERPC_REQUIRES="libsmb2 >= 7.0.0"
], [
    AC_MSG_NOTICE([Building without libsmb2: no named pipes])
    LIBDCERPC_REQUIRES=""
])
AM_CONDITIONAL([HAVE_LIBSMB2], [test "x$with_libsmb2" != "xno"])
AC_SUBST([LIBDCERPC_REQUIRES])

AC_DEFINE([HAVE_DCERPC_TCP], [1], [Build the TCP transport])

dnl  Kerberos over TCP, with MIT krb5's GSS-API. The option has the name
dnl  it has in libsmb2, whose configure passes it on. Without it Kerberos
dnl  is built if it can be.
AC_ARG_WITH([libkrb5],
            [AS_HELP_STRING([--without-libkrb5],
                            [Build without Kerberos for the TCP transport])],
            [], [with_libkrb5=check])
GSSAPI_LIBS=""
AS_IF([test "x$with_libkrb5" != "xno"], [
    AC_CHECK_HEADER([gssapi/gssapi_krb5.h], [
        AC_CHECK_LIB([gssapi_krb5], [gss_get_mic_iov_length],
                     [GSSAPI_LIBS="-lgssapi_krb5"])
    ])
])
AS_IF([test -n "$GSSAPI_LIBS"], [
    AC_DEFINE([HAVE_GSSAPI], [1], [Kerberos for the TCP transport])
], [
    AC_MSG_NOTICE([Building without Kerberos over TCP])
])
AC_SUBST([GSSAPI_LIBS])
AM_CONDITIONAL([HAVE_GSSAPI], [test -n "$GSSAPI_LIBS"])

AC_ARG_ENABLE([examples],
              [AS_HELP_STRING([--enable-examples],
                              [Build example programs])])

AM_CONDITIONAL([ENABLE_EXAMPLES],
               [test "$enable_examples" = "yes"])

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

dnl  The dcerpc utility loads coders with dlopen()
AS_IF([test "x$with_libsmb2" != "xno"], [
    AC_SEARCH_LIBS([dlopen], [dl], [],
                   [AC_MSG_ERROR([dlopen not found, libdl is required])])
])

dnl  ncurses is optional; without it the winreg-tui utility is not built.
have_ncurses=no
AC_CHECK_HEADERS([ncurses.h], [
    AC_CHECK_LIB([ncurses], [initscr], [have_ncurses=yes])
])
AM_CONDITIONAL([HAVE_NCURSES], [test "$have_ncurses" = "yes"])
AS_IF([test "$have_ncurses" != "yes"], [
    AC_MSG_NOTICE([ncurses not found: winreg-tui will not be built])
])

AC_CHECK_HEADERS([arpa/inet.h fcntl.h inttypes.h netinet/in.h poll.h \
                  stdint.h stdlib.h string.h sys/poll.h sys/socket.h \
                  sys/stat.h sys/types.h sys/unistd.h unistd.h])

AC_CONFIG_FILES([
    Makefile
    examples/Makefile
    include/Makefile
    srvsvc/Makefile
    wkssvc/Makefile
    samr/Makefile
    dssetup/Makefile
    netlogon/Makefile
    winreg/Makefile
    lsa/Makefile
    epm/Makefile
    oncrpc/Makefile
    tests/Makefile
    utils/Makefile
    libdcerpc.pc
])
AC_OUTPUT
