# oncrpc (RFC 5531) coders, generated from oncrpc.idl. They are not part
# of libdcerpc: an application that needs them links the static oncrpc
# library (and dcerpc). Like the codertest coders they use only the
# public libdcerpc API (idlcomp without --libdcerpc).
set(ONCRPC_GEN ${CMAKE_CURRENT_BINARY_DIR})
add_custom_command(
  OUTPUT ${ONCRPC_GEN}/oncrpc_coder.c ${ONCRPC_GEN}/oncrpc_coder.h
  COMMAND ${PYTHON3} ${CMAKE_CURRENT_SOURCE_DIR}/../idlcomp.py
          ${CMAKE_CURRENT_SOURCE_DIR}/oncrpc.idl
          -o ${ONCRPC_GEN}/oncrpc_coder.c.tmp
          --header ${ONCRPC_GEN}/oncrpc_coder.h
          --server-header ${ONCRPC_GEN}/oncrpc_server.h
  COMMAND ${CMAKE_COMMAND} -E rename ${ONCRPC_GEN}/oncrpc_coder.c.tmp
          ${ONCRPC_GEN}/oncrpc_coder.c
  DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/oncrpc.idl
          ${CMAKE_CURRENT_SOURCE_DIR}/../idlcomp.py
  COMMENT "Generating oncrpc coders from oncrpc.idl"
  VERBATIM)

add_library(oncrpc STATIC ${ONCRPC_GEN}/oncrpc_coder.c)
target_include_directories(oncrpc PUBLIC ${ONCRPC_GEN})
target_link_libraries(oncrpc PUBLIC dcerpc)
