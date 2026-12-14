---
title: "EX_CALLBACK_FUNCTION"
ko: "레지스트리 콜백 루틴"
kind: function
summary: "필터 드라이버의 RegistryCallback 루틴은 레지스트리 작업을 모니터링, 차단 또는 수정할 수 있다."
defined_in: "각 드라이버가 구현 (프로토타입: wdm.h)"
decl: driver_impl
module: "[[Executive Support]]"
related: ["[[CmRegisterCallback]]", "[[CmUnRegisterCallback]]", "[[ProbeForRead]]", "[[ZwOpenKey]]", "[[CmRegisterCallbackEx]]", "[[ZwCreateKey]]", "[[REG_DELETE_KEY_INFORMATION]]", "[[REG_POST_OPERATION_INFORMATION]]", "[[REG_SET_VALUE_KEY_INFORMATION]]", "[[REG_DELETE_VALUE_KEY_INFORMATION]]", "[[REG_SET_INFORMATION_KEY_INFORMATION]]", "[[REG_RENAME_KEY_INFORMATION]]", "[[REG_ENUMERATE_KEY_INFORMATION]]", "[[REG_ENUMERATE_VALUE_KEY_INFORMATION]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-ex_callback_function"
---

## 공식 설명

> A filter driver's RegistryCallback routine can monitor, block, or modify a registry operation.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Called at PASSIVE_LEVEL (see Remarks section). |
| 최소 지원 | Supported starting with Windows XP (see Return Value section). |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `CallbackContext` | in | The value that the driver passed as the *Context* parameter to CmRegisterCallback or CmRegisterCallbackEx when it registered this *RegistryCallback* routine. | [[CmRegisterCallback]], [[CmRegisterCallbackEx]] |
| `Argument1` | in, optional | A REG_NOTIFY_CLASS-typed value that identifies the type of registry operation that is being performed and whether the *RegistryCallback* routine is being called before or after the registry operation is performed. |  |
| `Argument2` | in, optional | A pointer to a structure that contains information that is specific to the type of registry operation. | [[REG_DELETE_KEY_INFORMATION]], [[REG_POST_OPERATION_INFORMATION]], [[REG_SET_VALUE_KEY_INFORMATION]], [[REG_DELETE_VALUE_KEY_INFORMATION]], [[REG_SET_INFORMATION_KEY_INFORMATION]], [[REG_RENAME_KEY_INFORMATION]], [[REG_ENUMERATE_KEY_INFORMATION]], [[REG_ENUMERATE_VALUE_KEY_INFORMATION]], [[REG_QUERY_KEY_INFORMATION]], [[REG_QUERY_VALUE_KEY_INFORMATION]], [[REG_QUERY_MULTIPLE_VALUE_KEY_INFORMATION]], [[REG_PRE_CREATE_KEY_INFORMATION]], [[REG_CREATE_KEY_INFORMATION]], [[REG_POST_CREATE_KEY_INFORMATION]], [[REG_KEY_HANDLE_CLOSE_INFORMATION]], [[REG_LOAD_KEY_INFORMATION]], [[REG_UNLOAD_KEY_INFORMATION]], [[REG_QUERY_KEY_SECURITY_INFORMATION]], [[REG_SET_KEY_SECURITY_INFORMATION]], [[REG_CALLBACK_CONTEXT_CLEANUP_INFORMATION]], [[REG_RESTORE_KEY_INFORMATION]], [[REG_SAVE_KEY_INFORMATION]], [[REG_REPLACE_KEY_INFORMATION]], [[REG_SAVE_MERGED_KEY_INFORMATION]] |

## 반환값

For more information about when a *RegistryCallback* routine should return each of these status values, see Filtering Registry Calls.

## 출처

- Microsoft Learn: [EX_CALLBACK_FUNCTION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-ex_callback_function)
