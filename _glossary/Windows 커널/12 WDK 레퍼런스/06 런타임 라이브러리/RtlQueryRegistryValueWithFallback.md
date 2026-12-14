---
title: "RtlQueryRegistryValueWithFallback"
ko: "폴백 핸들로 레지스트리 값 조회"
kind: function
summary: "기본 핸들로 레지스트리 키의 값 항목을 가져오고, 찾지 못하면 폴백 핸들을 사용한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Run-Time Library]]"
related: ["[[ZwCreateKey]]", "[[ZwOpenKey]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlqueryregistryvaluewithfallback"
---

## 공식 설명

> Retrieves a value entry for a registry key by using, a primary handle; if not found, uses the fallback handle.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib |
| 최소 지원 | Windows 10, version 1809 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `PrimaryHandle` | in | The handle to the key that is first used to query the value entries. | [[ZwCreateKey]], [[ZwOpenKey]] |
| `FallbackHandle` | in | The handle to use for querying the key if value is not found using the handle specified by _PrimaryHandle_. |  |
| `ValueName` | in | A pointer to string that contains the name of the value for which to retrieve data. |  |
| `ValueLength` | in | Specifies the size, in bytes, of the _ValueName_ string. |  |
| `ValueType` | Out | A pointer to a ULONG variable that receives the type of the value being queried. |  |
| `ValueData` | out | A pointer to a buffer that receives the value data. |  |
| `ResultLength` | out | A pointer to a variable that receives the value data size, in bytes. |  |

## 반환값

Returns STATUS_SUCCESS on success, or the appropriate error code on failure.

## 출처

- Microsoft Learn: [RtlQueryRegistryValueWithFallback](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlqueryregistryvaluewithfallback)
