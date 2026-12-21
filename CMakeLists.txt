cmake_minimum_required(VERSION 3.21)

project(ipm VERSION 0.0.1 LANGUAGES C)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

set(IPM_CORE_SOURCES
        src/endian.c
        src/device.c
        src/boot_link.c
        src/boot_modules.c
        src/boot_policy.c
        src/abi/frame.c
        src/abi/message.c
        src/cbor.c
        src/eap1_status.c
        src/ea01_dispatch.c
        src/memory.c
        src/memory_projection.c
)

add_library(ipm_core STATIC ${IPM_CORE_SOURCES})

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

foreach (test_name IN ITEMS endian device frame cbor boot_link boot_policy message eap1_status ea01_dispatch memory stream)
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

function(ipm_configure_domain target)
    target_compile_options(${target} PRIVATE
            -Wall -Wextra -Werror
            "$<$<C_COMPILER_ID:Clang>:-Wno-error=newline-eof>"
            -O2 -fno-builtin -ffreestanding -fno-pie
            -mno-red-zone -mgeneral-regs-only -fno-stack-protector)
    target_link_options(${target} PRIVATE
            -no-pie -static -nostdlib -Wl,--build-id=none
            "-Wl,-T,${CMAKE_CURRENT_SOURCE_DIR}/src/domain.ld")
    set_property(TARGET ${target} APPEND PROPERTY LINK_DEPENDS
            "${CMAKE_CURRENT_SOURCE_DIR}/src/domain.ld")
endfunction()

add_executable(ipm_domain EXCLUDE_FROM_ALL src/main.c ${IPM_CORE_SOURCES})
target_include_directories(ipm_domain PRIVATE include)
ipm_configure_domain(ipm_domain)
set_target_properties(ipm_domain PROPERTIES OUTPUT_NAME "IPM" SUFFIX ".ELF"
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/domain")

option(IPM_BUILD_MBOOT_STATUS_GUESTS "Build the freestanding x86-64 mBoot fixtures" OFF)
if (IPM_BUILD_MBOOT_STATUS_GUESTS)
    option(IPM_MEASURE_STATUS "Measure verified control round trips in the System guest" OFF)
    set(IPM_MBOOT_TEST "status" CACHE STRING "mBoot fixture: status, failure, service, publish-close, submit, range, revoke, write or execute")
    if (NOT IPM_MBOOT_TEST MATCHES "^(status|failure|service|publish-close|submit|range|revoke|write|execute)$")
        message(FATAL_ERROR "Unknown mBoot fixture: ${IPM_MBOOT_TEST}")
    endif ()
    foreach (domain IN ITEMS 1 3 4)
        set(target ipm_status_guest_${domain})
        add_executable(${target} tests/mboot_status_guest.c)
        target_include_directories(${target} PRIVATE include)
        target_compile_definitions(${target} PRIVATE IPM_MBOOT_DOMAIN=${domain})
        if (IPM_MBOOT_TEST STREQUAL "failure")
            target_compile_definitions(${target} PRIVATE IPM_MBOOT_FAIL_BOOT)
        elseif (NOT IPM_MBOOT_TEST STREQUAL "status")
            target_compile_definitions(${target} PRIVATE IPM_MBOOT_SUBMIT)
            if (IPM_MBOOT_TEST STREQUAL "service")
                target_compile_definitions(${target} PRIVATE IPM_MBOOT_SERVICE)
                if (IPM_MEASURE_STATUS AND domain EQUAL 1)
                    target_compile_definitions(${target} PRIVATE IPM_MEASURE_STATUS)
                    target_sources(${target} PRIVATE src/ea01_dispatch.c)
                endif ()
            elseif (IPM_MBOOT_TEST STREQUAL "publish-close")
                target_compile_definitions(${target} PRIVATE IPM_MBOOT_PUBLISH_CLOSE)
            elseif (IPM_MBOOT_TEST STREQUAL "range")
                target_compile_definitions(${target} PRIVATE IPM_MBOOT_RANGE)
            elseif (IPM_MBOOT_TEST STREQUAL "revoke")
                target_compile_definitions(${target} PRIVATE IPM_MBOOT_REVOKE)
            elseif (IPM_MBOOT_TEST STREQUAL "write")
                target_compile_definitions(${target} PRIVATE IPM_MBOOT_WRITE)
            elseif (IPM_MBOOT_TEST STREQUAL "execute")
                target_compile_definitions(${target} PRIVATE IPM_MBOOT_EXECUTE)
            endif ()
            if (NOT domain EQUAL 4)
                target_sources(${target} PRIVATE src/endian.c src/abi/frame.c src/abi/message.c src/cbor.c)
            endif ()
        endif ()
        ipm_configure_domain(${target})
        if (domain EQUAL 4)
            target_sources(${target} PRIVATE ${IPM_CORE_SOURCES})
            set(name IPM)
        elseif (domain EQUAL 1)
            set(name SYSTEM)
        else ()
            set(name APP)
        endif ()
        set_target_properties(${target} PROPERTIES OUTPUT_NAME "${name}" SUFFIX ".ELF")
    endforeach ()
    if (IPM_MBOOT_TEST MATCHES "^(service|publish-close)$")
        add_custom_target(ipm_mboot_status_guests
                DEPENDS ipm_status_guest_1 ipm_status_guest_3 ipm_domain)
    else ()
        add_custom_target(ipm_mboot_status_guests
                DEPENDS ipm_status_guest_1 ipm_status_guest_3 ipm_status_guest_4)
    endif ()
endif ()
