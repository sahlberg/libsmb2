set(SOURCES dcerpc
            epm-enum)

find_package(Curses)
if(CURSES_FOUND)
  list(APPEND SOURCES winreg-tui)
endif()

foreach(SRC ${SOURCES})
  # The target name "dcerpc" belongs to the library; the binary keeps it.
  if(SRC STREQUAL "dcerpc")
    set(TARGET dcerpc-tool)
  else()
    set(TARGET ${SRC})
  endif()
  add_executable(${TARGET} ${SRC}.c)
  set_target_properties(${TARGET} PROPERTIES OUTPUT_NAME ${SRC})
  target_compile_options(${TARGET} PRIVATE -Wall -Werror)
  target_compile_definitions(${TARGET} PRIVATE "_U_=__attribute__((unused))")
  target_link_libraries(${TARGET} dcerpc)
  install(TARGETS ${TARGET} RUNTIME DESTINATION ${INSTALL_BIN_DIR})
endforeach()

# The tcp:// URLs
target_sources(dcerpc-tool PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tcp-url.c)
target_sources(epm-enum PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tcp-url.c)

target_link_libraries(dcerpc-tool ${CMAKE_DL_LIBS})
# IDL-generated coders for services that are not part of libdcerpc,
# installed as <service>.so: "dcerpc" loads the one its URL names
target_compile_definitions(dcerpc-tool PRIVATE
    DCERPC_CODER_DIR="${INSTALL_LIB_DIR}/libdcerpc/coders")
install(FILES dcerpc.1 DESTINATION ${INSTALL_MAN_DIR}/man1)

# The target name "oncrpc" belongs to the coder library
add_executable(oncrpc-tool oncrpc.c)
set_target_properties(oncrpc-tool PROPERTIES OUTPUT_NAME oncrpc)
target_compile_options(oncrpc-tool PRIVATE -Wall -Werror)
target_link_libraries(oncrpc-tool oncrpc)
install(TARGETS oncrpc-tool RUNTIME DESTINATION ${INSTALL_BIN_DIR})
install(FILES oncrpc.1 DESTINATION ${INSTALL_MAN_DIR}/man1)

if(CURSES_FOUND)
  target_link_libraries(winreg-tui ${CURSES_LIBRARIES})
  target_include_directories(winreg-tui PRIVATE ${CURSES_INCLUDE_DIRS})
endif()
