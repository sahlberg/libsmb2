# libdcerpc pkg-config file

prefix=@CMAKE_INSTALL_PREFIX@
exec_prefix=@CMAKE_INSTALL_PREFIX@
libdir=@INSTALL_LIB_DIR@
includedir=@INSTALL_INC_DIR@

Name: libdcerpc
Description: DCE/RPC library (coders, TCP transport, and SMB2 named-pipe transport via libsmb2)
Version: @LIBDCERPC_VERSION@
Requires: @LIBDCERPC_REQUIRES@
Conflicts:
Libs: -L${libdir} -ldcerpc
Libs.private: @LIBDCERPC_LIBS_PRIVATE@
Cflags: -I${includedir}
