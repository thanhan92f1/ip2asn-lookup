cmake_minimum_required(VERSION 3.16)
project(ip2asn VERSION 0.1.0 DESCRIPTION "Offline IP to ASN / prefix / country lookup" LANGUAGES CXX)

if(CMAKE_SOURCE_DIR STREQUAL PROJECT_SOURCE_DIR)
  set(IP2ASN_TOP_LEVEL ON)
else()
  set(IP2ASN_TOP_LEVEL OFF)
endif()

option(IP2ASN_WITH_ZLIB "Read gzip-compressed input through zlib when it is found" ON)
option(IP2ASN_BUILD_TESTS "Build the unit tests" ${IP2ASN_TOP_LEVEL})
option(IP2ASN_BUILD_CLI "Build the ip2asn command line tool" ON)
option(IP2ASN_WERROR "Treat compiler warnings as errors" OFF)
option(IP2ASN_SANITIZE "Build everything with AddressSanitizer and UndefinedBehaviorSanitizer" OFF)

set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(IP2ASN_SANITIZE)
  if(MSVC)
    message(FATAL_ERROR "IP2ASN_SANITIZE is only supported with GCC and Clang")
  endif()
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all)
  add_link_options(-fsanitize=address,undefined)
endif()

function(ip2asn_set_warnings target)
  if(MSVC)
    target_compile_options(${target} PRIVATE /W4 /permissive- /utf-8)
    if(IP2ASN_WERROR)
      target_compile_options(${target} PRIVATE /WX)
    endif()
  else()
    target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic)
    if(IP2ASN_WERROR)
      target_compile_options(${target} PRIVATE -Werror)
    endif()
  endif()
endfunction()

# --- library -----------------------------------------------------------------
add_library(ip2asn
  src/ip.cpp
  src/database.cpp
  src/loaders.cpp
  src/binary.cpp)
add_library(ip2asn::ip2asn ALIAS ip2asn)
target_include_directories(ip2asn PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
  $<INSTALL_INTERFACE:include>)
target_compile_features(ip2asn PUBLIC cxx_std_17)
ip2asn_set_warnings(ip2asn)

if(IP2ASN_WITH_ZLIB)
  find_package(ZLIB QUIET)
  if(ZLIB_FOUND)
    target_link_libraries(ip2asn PRIVATE ZLIB::ZLIB)
    target_compile_definitions(ip2asn PRIVATE IP2ASN_HAVE_ZLIB=1)
    message(STATUS "ip2asn: gzip input enabled (zlib ${ZLIB_VERSION_STRING})")
  else()
    message(STATUS "ip2asn: zlib not found, gzip input disabled")
  endif()
endif()

# --- command line tool -------------------------------------------------------
if(IP2ASN_BUILD_CLI OR IP2ASN_BUILD_TESTS)
  add_library(ip2asn_cli STATIC src/cli.cpp)
  target_include_directories(ip2asn_cli PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
  target_link_libraries(ip2asn_cli PUBLIC ip2asn)
  ip2asn_set_warnings(ip2asn_cli)
endif()

if(IP2ASN_BUILD_CLI)
  add_executable(ip2asn_tool src/main.cpp)
  set_target_properties(ip2asn_tool PROPERTIES OUTPUT_NAME ip2asn)
  target_link_libraries(ip2asn_tool PRIVATE ip2asn_cli)
  ip2asn_set_warnings(ip2asn_tool)
endif()

# --- tests -------------------------------------------------------------------
if(IP2ASN_BUILD_TESTS)
  enable_testing()
  include(FetchContent)
  # Only the single header is used; SOURCE_SUBDIR points at a directory without
  # a CMakeLists.txt so doctest's own build files are never configured.
  FetchContent_Declare(doctest
    URL https://github.com/doctest/doctest/archive/refs/tags/v2.4.11.tar.gz
    URL_HASH SHA256=632ed2c05a7f53fa961381497bf8069093f0d6628c5f26286161fbd32a560186
    SOURCE_SUBDIR header-only-no-cmake)
  FetchContent_MakeAvailable(doctest)

  add_executable(ip2asn_tests
    tests/test_main.cpp
    tests/test_ip.cpp
    tests/test_database.cpp
    tests/test_loaders.cpp
    tests/test_binary.cpp
    tests/test_cli.cpp)
  target_include_directories(ip2asn_tests SYSTEM PRIVATE ${doctest_SOURCE_DIR}/doctest)
  target_link_libraries(ip2asn_tests PRIVATE ip2asn_cli)
  target_compile_definitions(ip2asn_tests PRIVATE
    IP2ASN_TEST_DATA="${CMAKE_CURRENT_SOURCE_DIR}/tests/data")
  if(IP2ASN_WITH_ZLIB AND ZLIB_FOUND)
    target_link_libraries(ip2asn_tests PRIVATE ZLIB::ZLIB)
    target_compile_definitions(ip2asn_tests PRIVATE IP2ASN_HAVE_ZLIB=1)
  endif()
  ip2asn_set_warnings(ip2asn_tests)
  add_test(NAME ip2asn_tests COMMAND ip2asn_tests WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR})
endif()

# --- install -----------------------------------------------------------------
include(GNUInstallDirs)
install(TARGETS ip2asn ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
install(DIRECTORY include/ip2asn DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
if(IP2ASN_BUILD_CLI)
  install(TARGETS ip2asn_tool RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()
