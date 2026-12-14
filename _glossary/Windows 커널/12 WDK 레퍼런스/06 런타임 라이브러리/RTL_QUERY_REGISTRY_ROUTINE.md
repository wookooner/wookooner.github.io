---
title: "RTL_QUERY_REGISTRY_ROUTINE"
ko: "레지스트리 질의 루틴"
kind: function
summary: "QueryRoutine 루틴은 앞선 RtlQueryRegistryValues 루틴 호출에서 요청한 레지스트리 값에 대한 정보를 제공한다."
defined_in: "각 드라이버가 구현 (프로토타입: wdm.h)"
decl: driver_impl
module: "[[Run-Time Library]]"
related: ["[[KEY_VALUE_BASIC_INFORMATION]]", "[[RtlQueryRegistryValues]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-rtl_query_registry_routine"
---

## 공식 설명

> The QueryRoutine routine provides information about a registry value that was requested in a preceding call to the RtlQueryRegistryValues routine.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Called at PASSIVE_LEVEL. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ValueName` | in | Specifies the registry key that is associated with the requested registry value. |  |
| `ValueType` | in | Specifies the type of registry value that is stored with the specified registry key. | [[KEY_VALUE_BASIC_INFORMATION]] |
| `ValueData` | in | A pointer to the data value that is associated with the specified registry key. | [[KEY_VALUE_BASIC_INFORMATION]] |
| `ValueLength` | in | Specifies the length, in bytes, of the value that *ValueData* points to. |  |
| `Context` | in, optional | Specifies the *Context* parameter value that the driver specified in the preceding call to RtlQueryRegistryValues. | [[RtlQueryRegistryValues]] |
| `EntryContext` | in, optional | Specifies an EntryContext value in a *QueryTable* array element that the driver specified in the preceding call to RtlQueryRegistryValues. | [[RtlQueryRegistryValues]] |

## 반환값

*QueryRoutine* returns STATUS_SUCCESS if the call is successful.

## 출처

- Microsoft Learn: [RTL_QUERY_REGISTRY_ROUTINE](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-rtl_query_registry_routine)
