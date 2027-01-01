cmake_minimum_required(VERSION 3.23)
project(Rws VERSION 2.0.0 LANGUAGES CXX)

# TK4CPP and std::expected require C++23.
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# MinGW (GCC for Windows): the assembler limits a COFF object to 65279 sections' worth of text unless told otherwise.
# Debug builds of the sources (cpp-httplib, OpenSSL headers, TK4CPP) exceed it without this flag.
if(MINGW)
    add_compile_options("$<$<COMPILE_LANGUAGE:CXX>:-Wa,-mbig-obj>")
    # A static libxml2 (and OpenSSL, built static) must not be declared as dllimport: without this define the
    # headers name __imp_ symbols that a static archive does not provide.
    add_compile_definitions(LIBXML_STATIC)
endif()

if(WIN32)
    # Windows system libraries of the static dependencies: Winsock (cpp-httplib, OpenSSL), the certificate store
    # (OpenSSL) and BCrypt (libxml2, OpenSSL). CMAKE_CXX_STANDARD_LIBRARIES puts them last on every link line, after
    # the static archives that need them.
    set(CMAKE_CXX_STANDARD_LIBRARIES "${CMAKE_CXX_STANDARD_LIBRARIES} -lws2_32 -lcrypt32 -lbcrypt")
endif()

option(RWS_ENABLE_TLS "Build HTTPS support (requires OpenSSL 3)" ON)
option(RWS_ENABLE_CASBIN "Build the Casbin authorization back end (currently OFF: see TODO.md)" OFF)

set(RWS_3RDPARTY_DIR "${CMAKE_CURRENT_SOURCE_DIR}/3rdParty" CACHE PATH "Folder with the third-party sources or links")

# ---------------------------------------------------------------------------
# cpp-httplib: header-only, exposed as an interface target.
# ---------------------------------------------------------------------------
if(NOT EXISTS "${RWS_3RDPARTY_DIR}/cpp-httplib/httplib.h")
    message(FATAL_ERROR "cpp-httplib not found in ${RWS_3RDPARTY_DIR}/cpp-httplib (see 3rdParty/README.md)")
endif()
add_library(rws_httplib INTERFACE)
target_include_directories(rws_httplib INTERFACE "${RWS_3RDPARTY_DIR}/cpp-httplib")

if(RWS_ENABLE_TLS)
    find_package(OpenSSL 3.0 REQUIRED)
    target_link_libraries(rws_httplib INTERFACE OpenSSL::SSL OpenSSL::Crypto)
    target_compile_definitions(rws_httplib INTERFACE CPPHTTPLIB_OPENSSL_SUPPORT)
endif()

# ---------------------------------------------------------------------------
# Casbin (access control): optional, OFF by default. Enable with -DRWS_ENABLE_CASBIN=ON.
# ---------------------------------------------------------------------------
if(RWS_ENABLE_CASBIN)
    if(NOT EXISTS "${RWS_3RDPARTY_DIR}/casbin-cpp/CMakeLists.txt")
        message(FATAL_ERROR "casbin-cpp not found in ${RWS_3RDPARTY_DIR}/casbin-cpp (see 3rdParty/README.md)")
    endif()
    set(CASBIN_BUILD_TEST      OFF CACHE BOOL "" FORCE)
    set(CASBIN_BUILD_BENCHMARK OFF CACHE BOOL "" FORCE)
    set(CASBIN_BUILD_PYTHON_BINDINGS OFF CACHE BOOL "" FORCE)
    set(CASBIN_INSTALL         OFF CACHE BOOL "" FORCE)
    add_subdirectory("${RWS_3RDPARTY_DIR}/casbin-cpp" "${CMAKE_BINARY_DIR}/casbin-cpp" EXCLUDE_FROM_ALL)
endif()

# ---------------------------------------------------------------------------
# TK4CPP: only the modules the server uses. jwt-cpp, nlohmann-json and soci are
# looked up in the same 3rdParty folder (TK4CPP_THIRD_PARTY_FOLDER).
# ---------------------------------------------------------------------------
if(NOT EXISTS "${RWS_3RDPARTY_DIR}/soci/CMakeLists.txt")
    message(FATAL_ERROR "soci not found in ${RWS_3RDPARTY_DIR}/soci (needed by TK4CPP::DB, see 3rdParty/README.md)")
endif()
if(NOT EXISTS "${RWS_3RDPARTY_DIR}/TK4CPP/CMakeLists.txt")
    message(FATAL_ERROR "TK4CPP not found in ${RWS_3RDPARTY_DIR}/TK4CPP (see 3rdParty/README.md)")
endif()
set(TK4CPP_THIRD_PARTY_FOLDER "${RWS_3RDPARTY_DIR}" CACHE PATH "" FORCE)
set(TK4CPP_BUILD_TESTS     OFF CACHE BOOL "" FORCE)
set(TK4CPP_BUILD_DOCS      OFF CACHE BOOL "" FORCE)
set(TK4CPP_BUILD_SHARED    OFF CACHE BOOL "" FORCE)
set(TK4CPP_BUILD_STATIC    ON  CACHE BOOL "" FORCE)
set(TK4CPP_BUILD_THREAD    ON  CACHE BOOL "" FORCE)
set(TK4CPP_BUILD_UTILITY   ON  CACHE BOOL "" FORCE)
set(TK4CPP_BUILD_DYNLIB    ON  CACHE BOOL "" FORCE)  # plugin loading (rws::DynLib was moved here)
set(TK4CPP_BUILD_LOGGING   ON  CACHE BOOL "" FORCE)  # console logging with flush per record (RwsSdk/Log.h)
set(TK4CPP_BUILD_CRYPTO    ON  CACHE BOOL "" FORCE)
set(TK4CPP_BUILD_JSON      ON  CACHE BOOL "" FORCE)
set(TK4CPP_JSON_BACKEND    NLOHMANN CACHE STRING "" FORCE)
set(TK4CPP_BUILD_XML       ON  CACHE BOOL "" FORCE)
set(TK4CPP_XML_BACKEND     LIBXML2 CACHE STRING "" FORCE)
set(TK4CPP_BUILD_ENCODE    OFF CACHE BOOL "" FORCE)  # not used yet: no Base64 in the server code
set(TK4CPP_BUILD_JWT       ON  CACHE BOOL "" FORCE)
set(TK4CPP_BUILD_DB        ON  CACHE BOOL "" FORCE)  # SQL access (SQLite); needs 3rdParty/soci and system SQLite3
set(TK4CPP_DB_BACKEND      SOCI CACHE STRING "" FORCE)
# PostgreSQL connector: adds the Soci PostgreSQL driver to TK4CPP::DB, which then links libpq.
option(RWS_ENABLE_POSTGRESQL "Build the PostgreSQL connector (TK4CPP::DB with libpq)" OFF)
set(TK4CPP_DB_POSTGRESQL   ${RWS_ENABLE_POSTGRESQL} CACHE BOOL "" FORCE)
foreach(_m SCHEDULER CSV ZIP PROCESS PROPERTIESFILE SAMPLING)
    set(TK4CPP_BUILD_${_m} OFF CACHE BOOL "" FORCE)
endforeach()
# One fmt for the whole program: SOCI and spdlog (in TK4CPP::Logging) both use the fmt target defined here.
# Defining it before TK4CPP keeps a single copy in the link (see TK4CPP modules/Logging).
if(NOT TARGET fmt::fmt)
    set(FMT_INSTALL OFF CACHE BOOL "" FORCE)
    # The static fmt is linked into the shared RwsSdk library, so it must be position independent.
    set(CMAKE_POSITION_INDEPENDENT_CODE ON)
    add_subdirectory("${RWS_3RDPARTY_DIR}/soci/3rdparty/fmt" "${CMAKE_BINARY_DIR}/fmt" EXCLUDE_FROM_ALL)
    unset(CMAKE_POSITION_INDEPENDENT_CODE)
endif()

add_subdirectory("${RWS_3RDPARTY_DIR}/TK4CPP" "${CMAKE_BINARY_DIR}/TK4CPP")

add_subdirectory(Sdk)
add_subdirectory(Server)
add_subdirectory(Admin)

option(RWS_BUILD_TESTS "Build the SDK self-test and the HTTP smoke test" OFF)
if(RWS_BUILD_TESTS)
    enable_testing()
    add_executable(rws_selftest tests/SdkSelfTest.cpp)
    target_link_libraries(rws_selftest PRIVATE RwsSdk)
    add_test(NAME rws_selftest COMMAND rws_selftest)

    # Run-time test of the plugin lifecycle: a real server on localhost, plugins loaded, unloaded and reloaded.
    add_library(rws_lifecycle_plugin MODULE tests/lifecycle/plugin.cpp)
    target_link_libraries(rws_lifecycle_plugin PRIVATE RwsSdk)
    set_target_properties(rws_lifecycle_plugin PROPERTIES PREFIX "" OUTPUT_NAME "lifecycle")
    add_executable(rws_lifecycle_test tests/LifecycleTest.cpp)
    target_link_libraries(rws_lifecycle_test PRIVATE RwsSdk)
    add_test(NAME rws_lifecycle COMMAND rws_lifecycle_test "$<TARGET_FILE:rws_lifecycle_plugin>")

    # HTTP smoke test: needs the Casbin back end (the default build denies everything, so there is nothing to test).
    # Needs curl and either sqlite3 or python3; the script exits with 77 (skipped) when they are missing.
    if(RWS_ENABLE_CASBIN)
        add_library(rws_smoke_plugin MODULE tests/smoke/plugin.cpp)
        target_link_libraries(rws_smoke_plugin PRIVATE RwsSdk)
        set_target_properties(rws_smoke_plugin PROPERTIES PREFIX "" OUTPUT_NAME "crm")
        add_test(NAME rws_smoke
            COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/tests/smoke/run_smoke.sh"
                "$<TARGET_FILE:Rws>" "$<TARGET_FILE:RwsAdmin>" "$<TARGET_FILE:rws_smoke_plugin>"
                "${CMAKE_CURRENT_SOURCE_DIR}/config/ACL/acl.conf"
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/smoke/rws_app_server_config.xml")
        set_tests_properties(rws_smoke PROPERTIES SKIP_RETURN_CODE 77)
    endif()
endif()
