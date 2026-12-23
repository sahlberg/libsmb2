# Copyright (C) 2026 by Ronnie Sahlberg <ronniesahlberg@gmail.com>
#
# Build the example srvsvc service.
#
#   ../../srvsvc/srvsvc.idl → srvsvc_coder.c/h, srvsvc_server.h
#   srvsvc_stubs.c + srvsvc_coder.c + ../serviced.c (-DSERVICE=srvsvc)
#     → binary "srvsvc"
#
# Prerequisites: libsmb2 + libdcerpc built in the tree.

CC ?= gcc
CFLAGS ?= -g -O2 -Wall -Wextra
CPPFLAGS += -I. -I.. -I../../../include -I../../../include/smb2 \
	-I../../include \
	"-D_U_=__attribute__((unused))" -D_GNU_SOURCE

SMB2_LIBDIR := $(shell test -d ../../../lib/.libs && echo ../../../lib/.libs || echo ../../../lib)
DCERPC_LIBDIR := $(shell test -d ../../.libs && echo ../../.libs || echo ../..)
LIBS += -L$(DCERPC_LIBDIR) -L$(SMB2_LIBDIR) -ldcerpc -lsmb2 \
	-lgssapi_krb5 -ldl -lpthread
LDFLAGS += -Wl,-rpath,$(abspath $(DCERPC_LIBDIR)) \
	-Wl,-rpath,$(abspath $(SMB2_LIBDIR))

IDLCOMP_PY = ../../idlcomp.py
IDL = ../../srvsvc/srvsvc.idl
GENERATED = srvsvc_coder.c srvsvc_coder.h srvsvc_server.h

PROG = srvsvc
OBJS = serviced.o srvsvc_stubs.o srvsvc_coder.o

.PHONY: all clean

all: $(PROG)

$(PROG): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS) $(LDFLAGS) $(LIBS)

$(GENERATED): $(IDL) $(IDLCOMP_PY)
	python3 $(IDLCOMP_PY) $(IDL) -o srvsvc_coder.c

srvsvc_coder.o: srvsvc_coder.c srvsvc_coder.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ srvsvc_coder.c

srvsvc_stubs.o: srvsvc_stubs.c ../serviced.h srvsvc_server.h srvsvc_coder.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ srvsvc_stubs.c

serviced.o: ../serviced.c ../dcerpcd_proto.h ../serviced.h srvsvc_server.h srvsvc_coder.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -DSERVICE=srvsvc \
		-DSERVICE_INIT=srvsvc_init -c -o $@ ../serviced.c

clean:
	rm -f $(PROG) $(OBJS) $(GENERATED)
