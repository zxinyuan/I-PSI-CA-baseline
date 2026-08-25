cmake_minimum_required(VERSION 3.10)
project(gc2pc C CXX)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

# Locates the emp-tool cmake helper package (installed by
# scripts/setup_deps.sh into deps/local, or any prefix passed via
# -DCMAKE_PREFIX_PATH) and reuses its compiler-flag setup, exactly the way
# emp-ot's and emp-agmpc's own CMakeLists.txt do. We look under
# CMAKE_PREFIX_PATH *first and exclusively* before falling back to a normal
# system search, so a pinned deps/local always wins over some unrelated
# emp-tool a machine happens to already have installed system-wide (e.g.
# from following emp-agmpc's own README on that machine previously) --
# exactly the kind of version-mismatch this repo pins against.
find_path(CMAKE_FOLDER NAMES cmake/emp-tool-config.cmake PATHS ${CMAKE_PREFIX_PATH} NO_DEFAULT_PATH)
if(NOT CMAKE_FOLDER)
  find_path(CMAKE_FOLDER NAMES cmake/emp-tool-config.cmake)
endif()
if(NOT CMAKE_FOLDER)
  message(FATAL_ERROR
    "Could not find emp-tool-config.cmake. Run scripts/setup_deps.sh first, "
    "or pass -DCMAKE_PREFIX_PATH=<prefix where emp-tool/emp-ot/emp-agmpc were installed>.")
endif()
include(${CMAKE_FOLDER}/cmake/emp-base.cmake)

find_package(emp-agmpc REQUIRED)
include_directories(${EMP-AGMPC_INCLUDE_DIRS})

add_library(gc2pc_common STATIC src/protocol_io.cpp)
target_link_libraries(gc2pc_common ${EMP-AGMPC_LIBRARIES})

add_executable(gc2pc_gen_circuit src/gen_circuit.cpp)
target_link_libraries(gc2pc_gen_circuit ${EMP-AGMPC_LIBRARIES})

add_executable(gc2pc_server src/server_main.cpp)
target_link_libraries(gc2pc_server gc2pc_common ${EMP-AGMPC_LIBRARIES})

add_executable(gc2pc_client src/client_main.cpp)
target_link_libraries(gc2pc_client gc2pc_common ${EMP-AGMPC_LIBRARIES})

add_executable(gc2pc_admin src/admin_main.cpp)
target_link_libraries(gc2pc_admin gc2pc_common ${EMP-AGMPC_LIBRARIES})
