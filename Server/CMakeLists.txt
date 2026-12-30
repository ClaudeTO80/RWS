cmake_minimum_required(VERSION 3.23)
project(RwsServer LANGUAGES CXX)

file(GLOB Rws_SRC CONFIGURE_DEPENDS "src/*.cpp")

add_executable(Rws ${Rws_SRC})
target_link_libraries(Rws PRIVATE RwsSdk)
