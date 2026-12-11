cmake_minimum_required(VERSION 3.21)

project(ipm VERSION 0.0.1 LANGUAGES C)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

add_library(ipm_core STATIC
        src/endian.c
        src/abi/frame.c
        src/abi/message.c
        src/cbor.c
)

target_include_directories(ipm_core PUBLIC
        include
)

target_compile_options(ipm_core PUBLIC
        -Wall
        -Wextra
        -Wpedantic
        -Wconversion
        -Wshadow
)

enable_testing()

foreach (test_name IN ITEMS endian frame cbor message)
    add_executable(ipm_${test_name}_test
            tests/${test_name}_test.c
            tests/framework/test.c
    )

    target_link_libraries(ipm_${test_name}_test PRIVATE
            ipm_core
    )

    add_test(
            NAME ${test_name}_test
            COMMAND ipm_${test_name}_test
    )
endforeach ()
