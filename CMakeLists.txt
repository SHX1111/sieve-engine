cmake_minimum_required(VERSION 3.16)
project(sieve_engine CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(MSVC)
  set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
  add_compile_options(/utf-8 /W4 /permissive-)
endif()
add_compile_definitions(UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX _WIN32_WINNT=0x0A00)

add_library(sieve_engine STATIC
  src/core/Types.cpp src/core/Process.cpp src/core/RegionMap.cpp src/core/ScanSession.cpp src/core/SmartScan.cpp
  src/core/PatternScan.cpp src/core/PointerScanner.cpp src/core/AddressExpr.cpp src/core/FreezeService.cpp
  src/core/Benchmark.cpp src/core/Guard.cpp src/core/I18n.cpp)
target_include_directories(sieve_engine PUBLIC src)
target_link_libraries(sieve_engine PUBLIC shell32 ole32 uuid)

add_executable(target tests/target.cpp)
add_executable(engine_test tests/engine_test.cpp)
target_link_libraries(engine_test PRIVATE sieve_engine)
add_executable(sieve_cli examples/sieve_cli.cpp)
target_link_libraries(sieve_cli PRIVATE sieve_engine)
