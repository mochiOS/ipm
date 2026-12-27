# Copyright (C) 2026 tas0dev
# SPDX-License-Identifier: GPL-3.0-only

# 公開フィールドの読み取りが成立する規則で、観測対象だけを置き換える。
file(READ "${CMAKE_CURRENT_LIST_DIR}/boot_state.c" source)
set(input "${CMAKE_CURRENT_BINARY_DIR}/verification_view.c")
set(output "${CMAKE_CURRENT_BINARY_DIR}/verification_view.eam")

foreach (field IN ITEMS state certificate ready dependencies cost fault)
    string(REPLACE "item.state" "item.${field}" rule "${source}")
    file(WRITE "${input}" "${rule}")
    file(REMOVE "${output}")
    execute_process(COMMAND "${EAC}" compile --module ::ipm --version 1.0.0
                    --idl "${CMAKE_CURRENT_LIST_DIR}/boot_state.idl"
                    --source "${input}" --output "${output}"
                    RESULT_VARIABLE result ERROR_VARIABLE error)

    if (field STREQUAL "state")
        if (NOT result STREQUAL "0" OR NOT EXISTS "${output}")
            message(FATAL_ERROR "公開状態の読み取りに失敗しました ${error}")
        endif ()
    elseif (result STREQUAL "0" OR EXISTS "${output}" OR NOT error MATCHES "unknown record field ${field}")
        message(FATAL_ERROR "管理情報 ${field} の読み取り拒否を確認できません ${error}")
    endif ()
endforeach ()

file(REMOVE "${input}")
