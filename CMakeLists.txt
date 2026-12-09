cmake_minimum_required(VERSION 3.21)

project(ipm VERSION 0.0.1 LANGUAGES C)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

add_executable(ipm_host
        src/main.c
        src/main.c
        include/abi/frame.h
        include/static.h
        include/ea01.h
        include/eap1.h
        include/endian.h
        src/endian.c
        src/abi/frame.c
)

target_include_directories(ipm_host PRIVATE
        include
)

target_compile_options(ipm_host PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        -Wconversion
        -Wshadow
)

enable_testing()