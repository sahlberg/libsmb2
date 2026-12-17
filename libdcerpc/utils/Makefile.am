bin_PROGRAMS = dcerpc epm-enum oncrpc

if HAVE_NCURSES
bin_PROGRAMS += winreg-tui
endif

dcerpc_SOURCES = dcerpc.c tcp-url.c tcp-url.h
epm_enum_SOURCES = epm-enum.c tcp-url.c tcp-url.h

AM_CPPFLAGS = \
	-I$(top_srcdir)/include \
	-I$(top_builddir)/srvsvc \
	-I$(top_builddir)/wkssvc \
	-I$(top_builddir)/samr \
	-I$(top_builddir)/dssetup \
	-I$(top_builddir)/netlogon \
	-I$(top_builddir)/winreg \
	-I$(top_builddir)/lsa \
	-I$(top_builddir)/epm \
	-I$(top_builddir)/oncrpc \
	$(LIBSMB2_CFLAGS) \
	"-D_U_=__attribute__((unused))" \
	-DDCERPC_CODER_DIR=\"$(coderdir)\" \
	-Wall -Werror

# IDL-generated coders for services that are not part of libdcerpc,
# installed as <service>.so: "dcerpc" loads the one its URL names
coderdir = $(pkglibdir)/coders

LDADD = ../libdcerpc.la $(LIBSMB2_LIBS)
winreg_tui_LDADD = $(LDADD) -lncurses
oncrpc_LDADD = ../oncrpc/liboncrpc.a $(LDADD)

dist_man_MANS = dcerpc.1 oncrpc.1

EXTRA_DIST = CMakeLists.txt
