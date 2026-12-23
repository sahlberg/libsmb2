/* -*-  mode:c; tab-width:8; c-basic-offset:8; indent-tabs-mode:nil;  -*- */
/*
   Copyright (C) 2026 by Ronnie Sahlberg <ronniesahlberg@gmail.com>

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/

/*
 * An example srvsvc service: NetrShareEnum at levels 0 and 1, with three
 * shares that do not exist. Every other call returns ERROR_NOT_SUPPORTED.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "srvsvc_server.h"
#include "serviced.h"

/* [MS-ERREF] 2.2 */
#define ERROR_NOT_SUPPORTED 50
#define ERROR_INVALID_LEVEL 124

#define NUM_SHARES 3

/* Not const: coding a string modifies its pointer for a while */
static struct srvsvc_SHARE_INFO_0 shares0[NUM_SHARES] = {
        { "Documents" },
        { "Printer" },
        { "IPC$" },
};

static struct srvsvc_SHARE_INFO_1 shares1[NUM_SHARES] = {
        { "Documents", SRVSVC_STYPE_DISKTREE, "Fake documents" },
        { "Printer", SRVSVC_STYPE_PRINTQ, "Fake printer" },
        { "IPC$", SRVSVC_STYPE_IPC | SRVSVC_STYPE_SPECIAL, "Fake IPC" },
};

/*
 * The whole list is in one reply, so PreferedMaximumLength and ResumeHandle
 * are not used.
 */
int
srvsvc_NetrShareEnum_stub(struct dcerpc_context *dce, struct dcerpc_pdu *pdu,
                          void *reqv, void *repv)
{
        struct srvsvc_NetrShareEnum_req *req = reqv;
        struct srvsvc_NetrShareEnum_rep *rep = repv;

        (void)dce;
        (void)pdu;
        rep->InfoStruct.Level = req->InfoStruct.Level;
        switch (req->InfoStruct.Level) {
        case SRVSVC_SHARE_INFO_0:
                rep->InfoStruct.ShareInfo.Level0.EntriesRead = NUM_SHARES;
                rep->InfoStruct.ShareInfo.Level0.Buffer = shares0;
                break;
        case SRVSVC_SHARE_INFO_1:
                rep->InfoStruct.ShareInfo.Level1.EntriesRead = NUM_SHARES;
                rep->InfoStruct.ShareInfo.Level1.Buffer = shares1;
                break;
        default:
                rep->status = ERROR_INVALID_LEVEL;
                return 0;
        }
        rep->TotalEntries = NUM_SHARES;
        return 0;
}

#define NOT_SUPPORTED(proc)                                             \
int                                                                     \
srvsvc_##proc##_stub(struct dcerpc_context *dce, struct dcerpc_pdu *pdu, \
                     void *reqv, void *repv)                            \
{                                                                       \
        struct srvsvc_##proc##_rep *rep = repv;                         \
                                                                        \
        (void)dce;                                                      \
        (void)pdu;                                                      \
        (void)reqv;                                                     \
        rep->status = ERROR_NOT_SUPPORTED;                              \
        return 0;                                                       \
}

/* The reply says which level its, empty, list is */
#define NOT_SUPPORTED_ENUM(proc)                                        \
int                                                                     \
srvsvc_##proc##_stub(struct dcerpc_context *dce, struct dcerpc_pdu *pdu, \
                     void *reqv, void *repv)                            \
{                                                                       \
        struct srvsvc_##proc##_req *req = reqv;                         \
        struct srvsvc_##proc##_rep *rep = repv;                         \
                                                                        \
        (void)dce;                                                      \
        (void)pdu;                                                      \
        rep->InfoStruct.Level = req->InfoStruct.Level;                  \
        rep->status = ERROR_NOT_SUPPORTED;                              \
        return 0;                                                       \
}

NOT_SUPPORTED_ENUM(NetrConnectionEnum)
NOT_SUPPORTED_ENUM(NetrFileEnum)
NOT_SUPPORTED_ENUM(NetrSessionEnum)
NOT_SUPPORTED(NetrFileGetInfo)
NOT_SUPPORTED(NetrFileClose)
NOT_SUPPORTED(NetrSessionDel)
NOT_SUPPORTED(NetrShareAdd)
NOT_SUPPORTED(NetrShareGetInfo)
NOT_SUPPORTED(NetrShareSetInfo)
NOT_SUPPORTED(NetrShareDel)
NOT_SUPPORTED(NetrShareDelSticky)
NOT_SUPPORTED(NetrShareCheck)
NOT_SUPPORTED(NetrServerGetInfo)
NOT_SUPPORTED(NetrServerSetInfo)
NOT_SUPPORTED(NetrServerStatisticsGet)
NOT_SUPPORTED(NetrRemoteTOD)

struct dcerpc_stub srvsvc_stubs[] = {
        { SRVSVC_NETRCONNECTIONENUM, "NetrConnectionEnum",
          srvsvc_NetrConnectionEnum_stub },
        { SRVSVC_NETRFILEENUM, "NetrFileEnum", srvsvc_NetrFileEnum_stub },
        { SRVSVC_NETRFILEGETINFO, "NetrFileGetInfo",
          srvsvc_NetrFileGetInfo_stub },
        { SRVSVC_NETRFILECLOSE, "NetrFileClose", srvsvc_NetrFileClose_stub },
        { SRVSVC_NETRSESSIONENUM, "NetrSessionEnum",
          srvsvc_NetrSessionEnum_stub },
        { SRVSVC_NETRSESSIONDEL, "NetrSessionDel",
          srvsvc_NetrSessionDel_stub },
        { SRVSVC_NETRSHAREADD, "NetrShareAdd", srvsvc_NetrShareAdd_stub },
        { SRVSVC_NETRSHAREENUM, "NetrShareEnum", srvsvc_NetrShareEnum_stub },
        { SRVSVC_NETRSHAREGETINFO, "NetrShareGetInfo",
          srvsvc_NetrShareGetInfo_stub },
        { SRVSVC_NETRSHARESETINFO, "NetrShareSetInfo",
          srvsvc_NetrShareSetInfo_stub },
        { SRVSVC_NETRSHAREDEL, "NetrShareDel", srvsvc_NetrShareDel_stub },
        { SRVSVC_NETRSHAREDELSTICKY, "NetrShareDelSticky",
          srvsvc_NetrShareDelSticky_stub },
        { SRVSVC_NETRSHARECHECK, "NetrShareCheck",
          srvsvc_NetrShareCheck_stub },
        { SRVSVC_NETRSERVERGETINFO, "NetrServerGetInfo",
          srvsvc_NetrServerGetInfo_stub },
        { SRVSVC_NETRSERVERSETINFO, "NetrServerSetInfo",
          srvsvc_NetrServerSetInfo_stub },
        { SRVSVC_NETRSERVERSTATISTICSGET, "NetrServerStatisticsGet",
          srvsvc_NetrServerStatisticsGet_stub },
        { SRVSVC_NETRREMOTETOD, "NetrRemoteTOD", srvsvc_NetrRemoteTOD_stub },
        { -1, NULL, NULL }
};

/* The list is not secret: TCP clients do not have to authenticate */
int
srvsvc_init(const char *config, struct service_options *opts)
{
        (void)config;
        opts->allow_nobody = 1;
        return 0;
}
