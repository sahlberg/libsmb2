# oncrpc (RFC 5531) coders, generated from oncrpc.idl, and the coders of
# the ONC RPC programs, generated from <program>/<program><version>.idl.
# They are not part of libdcerpc: an application that needs them links
# the static oncrpc library (and dcerpc). Like the codertest coders they
# use only the public libdcerpc API (idlcomp without --libdcerpc).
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

add_custom_command(
  OUTPUT ${ONCRPC_GEN}/pmap3_coder.c ${ONCRPC_GEN}/pmap3_coder.h
  COMMAND ${PYTHON3} ${CMAKE_CURRENT_SOURCE_DIR}/../idlcomp.py
          ${CMAKE_CURRENT_SOURCE_DIR}/pmap/pmap3.idl
          -o ${ONCRPC_GEN}/pmap3_coder.c.tmp
          --header ${ONCRPC_GEN}/pmap3_coder.h
          --server-header ${ONCRPC_GEN}/pmap3_server.h
  COMMAND ${CMAKE_COMMAND} -E rename ${ONCRPC_GEN}/pmap3_coder.c.tmp
          ${ONCRPC_GEN}/pmap3_coder.c
  DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/pmap/pmap3.idl
          ${CMAKE_CURRENT_SOURCE_DIR}/../idlcomp.py
  COMMENT "Generating pmap3 coders from pmap/pmap3.idl"
  VERBATIM)

add_library(oncrpc STATIC ${ONCRPC_GEN}/oncrpc_coder.c
                          ${ONCRPC_GEN}/pmap3_coder.c)
target_include_directories(oncrpc PUBLIC ${ONCRPC_GEN})
target_link_libraries(oncrpc PUBLIC dcerpc)
