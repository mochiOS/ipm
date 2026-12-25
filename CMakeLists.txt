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
        src/boot_query.c
        src/boot_effect.c
        src/boot_relation.c
        src/abi/frame.c
        src/abi/message.c
        src/cbor.c
        src/eap1_status.c
        src/delegation.c
        src/query.c
        src/ea01_dispatch.c
        src/invariant.c
        src/memory_registry.c
        src/transition.c
        src/storage.c
        src/network.c
        src/memory.c
        src/memory_claim.c
        src/frame_access.c
        src/code_rule.c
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

foreach (test_name IN ITEMS endian device frame cbor boot_link boot_policy boot_query message eap1_status clock delegation query ea01_dispatch memory frame_access code_rule transition storage network repair invariant stream)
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

if (CMAKE_SYSTEM_NAME STREQUAL "Linux")
    foreach (target IN ITEMS ipm_storage_test ipm_network_test)
        target_compile_definitions(${target} PRIVATE IPM_TEST_POSIX _POSIX_C_SOURCE=200809L)
    endforeach ()
endif ()

find_program(IPM_EAC eac)
if (IPM_EAC)
    add_executable(ipm_boot_registry_test tests/boot_registry_test.c tests/framework/test.c)
    target_link_libraries(ipm_boot_registry_test PRIVATE ipm_core)
    if (CMAKE_SYSTEM_NAME STREQUAL "Linux")
        find_package(Threads REQUIRED)
        target_sources(ipm_boot_registry_test PRIVATE tests/boot_concurrency.c)
        target_link_libraries(ipm_boot_registry_test PRIVATE Threads::Threads)
        target_compile_definitions(ipm_boot_registry_test PRIVATE IPM_TEST_CONCURRENCY)
    endif ()

    foreach (fixture IN ITEMS boot_query boot_resource boot_effect boot_relation_limit boot_enum boot_repair)
        set(module "${CMAKE_CURRENT_BINARY_DIR}/${fixture}.eam")
        add_custom_command(OUTPUT "${module}"
                COMMAND "${CMAKE_COMMAND}" -E rm -f "${module}"
                COMMAND "${IPM_EAC}" compile --module ::ipm --version 1.0.0
                        --idl "${CMAKE_CURRENT_SOURCE_DIR}/tests/${fixture}.idl"
                        --source "${CMAKE_CURRENT_SOURCE_DIR}/tests/${fixture}.c" --output "${module}"
                DEPENDS tests/${fixture}.idl tests/${fixture}.c "${IPM_EAC}"
                VERBATIM)
        target_sources(ipm_boot_registry_test PRIVATE "${module}")
    endforeach ()
    add_test(NAME boot_registry_test COMMAND ipm_boot_registry_test boot_query.eam boot_resource.eam boot_effect.eam boot_relation_limit.eam boot_enum.eam boot_repair.eam)
endif ()

if (UNIX)
    add_executable(ipm_invariant_benchmark EXCLUDE_FROM_ALL tests/invariant_benchmark.c)
    target_link_libraries(ipm_invariant_benchmark PRIVATE ipm_core)
endif ()

# モジュールの検証・評価処理を固定された通信領域の手前に収める。
set_source_files_properties(src/boot_link.c src/boot_modules.c src/boot_policy.c
        src/boot_query.c src/boot_effect.c src/boot_relation.c
        PROPERTIES COMPILE_OPTIONS "-Os")

function(ipm_configure_domain target)
    target_compile_options(${target} PRIVATE
            -Wall -Wextra -Werror
            "$<$<C_COMPILER_ID:Clang>:-Wno-error=newline-eof>"
            -O2 -ffunction-sections -fdata-sections -fno-builtin -ffreestanding -fno-pie
            -mno-red-zone -mgeneral-regs-only -fno-stack-protector)
    target_link_options(${target} PRIVATE
            -no-pie -static -nostdlib -Wl,--build-id=none -Wl,--gc-sections
            "-Wl,-T,${CMAKE_CURRENT_SOURCE_DIR}/src/domain.ld")
    set_property(TARGET ${target} APPEND PROPERTY LINK_DEPENDS
            "${CMAKE_CURRENT_SOURCE_DIR}/src/domain.ld")
endfunction()

add_executable(ipm_domain EXCLUDE_FROM_ALL src/main.c ${IPM_CORE_SOURCES})
target_include_directories(ipm_domain PRIVATE include)
ipm_configure_domain(ipm_domain)
set_target_properties(ipm_domain PROPERTIES OUTPUT_NAME "IPM" SUFFIX ".ELF"
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/domain")

set(IPM_RECOVERY "" CACHE STRING "Fixed memory recovery notification")
if (NOT IPM_RECOVERY STREQUAL "")
    if (NOT IPM_RECOVERY STREQUAL "mapping-result-unavailable@2")
        message(FATAL_ERROR "Unsupported recovery contract")
    endif ()

    add_executable(ipm_recovery EXCLUDE_FROM_ALL src/recovery.c src/endian.c)
    target_include_directories(ipm_recovery PRIVATE include)
    ipm_configure_domain(ipm_recovery)
    set_target_properties(ipm_recovery PROPERTIES OUTPUT_NAME "RECOVERY" SUFFIX ".ELF"
            RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/domain")
    add_dependencies(ipm_domain ipm_recovery)
    target_compile_definitions(ipm_domain PRIVATE IPM_RECOVERY)
endif ()

set(IPM_MNU_QUERIES "" CACHE STRING "Fully qualified mnu queries authorized by the boot profile")
set(IPM_MNU_EFFECTS "" CACHE STRING "mnu Effect names and logical target IDs")
if (NOT IPM_MNU_QUERIES STREQUAL "" OR NOT IPM_MNU_EFFECTS STREQUAL "")
    set(names "${IPM_MNU_QUERIES}")
    list(LENGTH names count)
    list(REMOVE_DUPLICATES names)
    list(LENGTH names unique)
    if (NOT count EQUAL unique OR count GREATER 64)
        message(FATAL_ERROR "Invalid mnu query count or duplicate query")
    endif ()

    list(SORT names)
    set(entries "")
    foreach (name IN LISTS names)
        string(LENGTH "${name}" length)
        if (length GREATER 255 OR NOT name MATCHES "^::ipm(::[A-Za-z_][A-Za-z0-9_]*)+$")
            message(FATAL_ERROR "Invalid mnu query name")
        endif ()
        string(APPEND entries "{{(const uint8_t *)\"${name}\", ${length}}, 0},\n")
    endforeach ()
    foreach (effect IN LISTS IPM_MNU_EFFECTS)
        if (NOT effect MATCHES "^(::ipm(::[A-Za-z_][A-Za-z0-9_]*)+)@([1-9][0-9]([+][1-9][0-9])*)$")
            message(FATAL_ERROR "Invalid mnu effect binding")
        endif ()
        set(name "${CMAKE_MATCH_1}")
        string(REPLACE "+" ";" ids "${CMAKE_MATCH_3}")
        set(mask "UINT64_C(0)")
        set(previous 31)
        foreach (id IN LISTS ids)
            if (id LESS_EQUAL previous OR id GREATER 95)
                message(FATAL_ERROR "Expected increasing logical IDs in 32..95")
            endif ()
            set(previous "${id}")
            math(EXPR shift "${id}-32")
            string(APPEND mask " | (UINT64_C(1) << ${shift})")
        endforeach ()
        string(LENGTH "${name}" length)
        math(EXPR count "${count}+1")
        if (count GREATER 64 OR length GREATER 255 OR name IN_LIST names)
            message(FATAL_ERROR "Invalid mnu effect target or duplicate operation")
        endif ()
        list(APPEND names "${name}")
        string(APPEND entries "{{(const uint8_t *)\"${name}\", ${length}}, ${mask}},\n")
    endforeach ()
    file(GENERATE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/system_queries.inc" CONTENT "${entries}")
    target_include_directories(ipm_domain PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
    target_compile_definitions(ipm_domain PRIVATE IPM_SYSTEM_QUERY)
endif ()

option(IPM_BUILD_MBOOT_STATUS_GUESTS "Build the freestanding x86-64 mBoot fixtures" OFF)
if (IPM_BUILD_MBOOT_STATUS_GUESTS)
    if (IPM_TEST_CODE_RULE)
        file(READ "${IPM_TEST_CODE_RULE}" rule HEX)
        if (NOT rule MATCHES "^[0-9a-f]+$")
            message(FATAL_ERROR "Empty code rule")
        endif ()
        string(REGEX REPLACE "(..)" "0x\\1," rule "${rule}")
        file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/test_rule.inc" "${rule}")
        target_include_directories(ipm_domain PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
        target_compile_definitions(ipm_domain PRIVATE IPM_TEST_CODE_RULE=1)
    endif ()
    set(IPM_EXPECT_POLICY_REASON "" CACHE STRING "Expected refusal in the System guest")
    if (NOT IPM_EXPECT_POLICY_REASON MATCHES "^(|1|4|5|10)$")
        message(FATAL_ERROR "Invalid policy reason")
    endif ()
    option(IPM_MEASURE_STATUS "Measure verified control round trips in the System guest" OFF)
    set(IPM_MBOOT_TEST "status" CACHE STRING "mBoot fixture: status, failure, service, query, modules-query, execute-loss, publish-close, submit, range, revoke, write, execute, clock-write, clock-execute, text-write or data-execute")
    if (NOT IPM_MBOOT_TEST MATCHES "^(status|failure|service|query|modules-query|execute-loss|publish-close|submit|range|revoke|write|execute|clock-write|clock-execute|text-write|data-execute)$")
        message(FATAL_ERROR "Unknown mBoot fixture: ${IPM_MBOOT_TEST}")
    endif ()
    if (IPM_MBOOT_TEST STREQUAL "query")
        target_compile_definitions(ipm_domain PRIVATE IPM_TEST_QUERY)
    endif ()
    if (IPM_TEST_TIMED_OPERATION)
        if (NOT IPM_MBOOT_TEST STREQUAL "modules-query" OR IPM_MNU_QUERIES STREQUAL "")
            message(FATAL_ERROR "Timed operation tests require a signed module")
        endif ()
        target_compile_definitions(ipm_domain PRIVATE IPM_TEST_TIMED_OPERATION)
    endif ()
    option(IPM_TEST_HANDOFF_FAULT "Stop the IPM after the first mapping handoff" OFF)
    if (IPM_TEST_HANDOFF_FAULT)
        if (NOT IPM_MBOOT_TEST STREQUAL "service")
            message(FATAL_ERROR "Handoff fault requires the IPM service fixture")
        endif ()
        target_compile_definitions(ipm_domain PRIVATE IPM_TEST_HANDOFF_FAULT)
    endif ()
    if (IPM_TEST_TIMED_CPU)
        target_compile_definitions(ipm_domain PRIVATE IPM_TEST_TIMED_CPU)
    endif ()
    if (IPM_TEST_SECOND_USE)
        if (NOT IPM_RECOVERY OR NOT IPM_MBOOT_TEST MATCHES "^(publish-close|execute-loss)$")
            message(FATAL_ERROR "Second use requires the recovery test fixture")
        endif ()
        target_compile_definitions(ipm_domain PRIVATE IPM_TEST_SECOND_USE)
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
            if (IPM_MBOOT_TEST MATCHES "^(service|query|modules-query)$")
                target_compile_definitions(${target} PRIVATE IPM_MBOOT_SERVICE)
                if (IPM_MBOOT_TEST MATCHES "^(query|modules-query)$")
                    target_compile_definitions(${target} PRIVATE IPM_TEST_QUERY)
                endif ()
                if (IPM_MBOOT_TEST STREQUAL "modules-query")
                    target_compile_definitions(${target} PRIVATE IPM_TEST_SIGNED_QUERY)
                    if (IPM_TEST_TIMED_OPERATION)
                        target_compile_definitions(${target} PRIVATE IPM_TEST_TIMED_OPERATION)
                    endif ()
                    if (NOT IPM_MNU_EFFECTS STREQUAL "")
                        target_compile_definitions(${target} PRIVATE IPM_TEST_EFFECT)
                    elseif (IPM_MNU_QUERIES STREQUAL "::ipm::Queries::count")
                        target_compile_definitions(${target} PRIVATE IPM_TEST_RESTRICTED_QUERY)
                    endif ()
                endif ()
                if (IPM_EXPECT_POLICY_REASON AND domain EQUAL 1)
                    target_compile_definitions(${target} PRIVATE IPM_EXPECT_POLICY_REASON=${IPM_EXPECT_POLICY_REASON})
                endif ()
                if (IPM_MEASURE_STATUS AND domain EQUAL 1)
                    target_compile_definitions(${target} PRIVATE IPM_MEASURE_STATUS)
                    target_sources(${target} PRIVATE src/ea01_dispatch.c src/delegation.c src/query.c)
                endif ()
            elseif (IPM_MBOOT_TEST STREQUAL "execute-loss")
                target_compile_definitions(${target} PRIVATE IPM_MBOOT_EXECUTE_LOSS)
            elseif (IPM_MBOOT_TEST STREQUAL "publish-close")
                target_compile_definitions(${target} PRIVATE IPM_MBOOT_PUBLISH_CLOSE)
                if (IPM_RECOVERY)
                    target_compile_definitions(${target} PRIVATE IPM_TEST_RECOVERY)
                    if (IPM_TEST_HANDOFF_RECOVERY)
                        target_compile_definitions(${target} PRIVATE IPM_TEST_HANDOFF_RECOVERY)
                    endif ()
                    if (IPM_TEST_SECOND_USE AND NOT IPM_TEST_RESUME_DENIED)
                        target_compile_definitions(${target} PRIVATE IPM_TEST_SECOND_USE)
                        if (IPM_TEST_RESUME_CLOSE)
                            target_compile_definitions(${target} PRIVATE IPM_TEST_RESUME_CLOSE)
                        endif ()
                    endif ()
                endif ()
            elseif (IPM_MBOOT_TEST STREQUAL "range")
                target_compile_definitions(${target} PRIVATE IPM_MBOOT_RANGE)
            elseif (IPM_MBOOT_TEST STREQUAL "revoke")
                target_compile_definitions(${target} PRIVATE IPM_MBOOT_REVOKE)
            elseif (IPM_MBOOT_TEST STREQUAL "text-write")
                target_compile_definitions(${target} PRIVATE IPM_MBOOT_TEXT_WRITE)
            elseif (IPM_MBOOT_TEST STREQUAL "data-execute")
                target_compile_definitions(${target} PRIVATE IPM_MBOOT_DATA_EXECUTE)
            elseif (IPM_MBOOT_TEST STREQUAL "clock-write")
                target_compile_definitions(${target} PRIVATE IPM_MBOOT_CLOCK_WRITE)
            elseif (IPM_MBOOT_TEST STREQUAL "clock-execute")
                target_compile_definitions(${target} PRIVATE IPM_MBOOT_CLOCK_EXECUTE)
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
    if (IPM_MBOOT_TEST MATCHES "^(service|query|modules-query|execute-loss|publish-close)$")
        add_custom_target(ipm_mboot_status_guests
                DEPENDS ipm_status_guest_1 ipm_status_guest_3 ipm_domain)
    else ()
        add_custom_target(ipm_mboot_status_guests
                DEPENDS ipm_status_guest_1 ipm_status_guest_3 ipm_status_guest_4)
    endif ()
endif ()
