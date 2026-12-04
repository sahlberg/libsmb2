if ENABLE_EXAMPLES
    MAYBE_EXAMPLES = examples
endif

if BUILD_POSIX_UTILS
    MAYBE_UTILS = utils
endif

SUBDIRS = include lib $(LIBDCERPC_SUBDIR) $(MAYBE_UTILS) . $(MAYBE_EXAMPLES)
DIST_SUBDIRS = include lib $(LIBDCERPC_SUBDIR) utils examples tests
ACLOCAL_AMFLAGS = -I m4

pkgconfigdir = $(libdir)/pkgconfig
pkgconfig_DATA = libsmb2.pc

EXTRA_DIST = \
	LICENCE-LGPL-2.1.txt \
	libsmb2.pc.in

test: all
	$(MAKE) -C tests test
