# oncrpc ([RFC 5531]) coders, generated from oncrpc.idl, and the coders of
# the ONC RPC programs, generated from <program>/<program>.idl.
# They are not part of libdcerpc: an application that needs them links
# liboncrpc.a (and libdcerpc). Like the codertest coders they use only
# the public libdcerpc API (idlcomp without --libdcerpc).

noinst_LIBRARIES = liboncrpc.a

liboncrpc_a_CPPFLAGS = -I$(top_srcdir)/include
liboncrpc_a_CFLAGS = $(WARN_CFLAGS)

nodist_liboncrpc_a_SOURCES = oncrpc_coder.c oncrpc_coder.h \
	pmap_coder.c pmap_coder.h

BUILT_SOURCES = oncrpc_coder.c oncrpc_coder.h pmap_coder.c pmap_coder.h

oncrpc_coder.c: $(srcdir)/oncrpc.idl $(top_srcdir)/idlcomp.py
	$(PYTHON3) $(top_srcdir)/idlcomp.py $(srcdir)/oncrpc.idl \
		-o oncrpc_coder.c.tmp --header oncrpc_coder.h \
		--server-header oncrpc_server.h
	mv oncrpc_coder.c.tmp $@

oncrpc_coder.h: oncrpc_coder.c
	@test -f $@ || { rm -f oncrpc_coder.c; \
		$(MAKE) $(AM_MAKEFLAGS) oncrpc_coder.c; }

pmap_coder.c: $(srcdir)/pmap/pmap.idl $(top_srcdir)/idlcomp.py
	$(PYTHON3) $(top_srcdir)/idlcomp.py $(srcdir)/pmap/pmap.idl \
		-o pmap_coder.c.tmp --header pmap_coder.h \
		--server-header pmap_server.h
	mv pmap_coder.c.tmp $@

pmap_coder.h: pmap_coder.c
	@test -f $@ || { rm -f pmap_coder.c; \
		$(MAKE) $(AM_MAKEFLAGS) pmap_coder.c; }

CLEANFILES = oncrpc_coder.c oncrpc_coder.c.tmp oncrpc_coder.h oncrpc_server.h \
	pmap_coder.c pmap_coder.c.tmp pmap_coder.h pmap_server.h

EXTRA_DIST = oncrpc.idl pmap/pmap.idl CMakeLists.txt
