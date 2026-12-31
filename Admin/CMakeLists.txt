cmake_minimum_required(VERSION 3.23)
project(RwsAdmin LANGUAGES CXX)

# Administrator command line: grants and memberships on the authentication database (see RwsAdmin.cpp).
add_executable(RwsAdmin src/RwsAdmin.cpp)
target_link_libraries(RwsAdmin PRIVATE RwsSdk)
