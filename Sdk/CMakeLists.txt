cmake_minimum_required(VERSION 3.23)
project(RwsSdk LANGUAGES CXX)

file(GLOB RwsSdk_SRC CONFIGURE_DEPENDS "src/*.cpp")

if(WIN32)
	set(CMAKE_WINDOWS_EXPORT_ALL_SYMBOLS ON)
endif()

add_library(RwsSdk SHARED ${RwsSdk_SRC})

target_include_directories(RwsSdk PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")

# Casbin is optional (see the top-level RWS_ENABLE_CASBIN option). It adds RWS_WITH_CASBIN for the sources.
if(RWS_ENABLE_CASBIN)
	target_compile_definitions(RwsSdk PUBLIC RWS_WITH_CASBIN)
	target_link_libraries(RwsSdk PUBLIC casbin)
endif()

target_link_libraries(RwsSdk PUBLIC
	rws_httplib
	TK4CPP::Crypto
	TK4CPP::DB
	TK4CPP::DynLib
	TK4CPP::JSON
	TK4CPP::JWT
	TK4CPP::Logging
	TK4CPP::XML)

