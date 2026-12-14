---
title: "ZwQueryValueKey"
ko: "레지스트리 값 항목 조회"
kind: function
summary: "ZwQueryValueKey 루틴은 레지스트리 키의 값 항목을 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Configuration Manager]]"
related: ["[[KEY_VALUE_BASIC_INFORMATION]]", "[[KEY_VALUE_FULL_INFORMATION]]", "[[KEY_VALUE_PARTIAL_INFORMATION]]", "[[ZwCreateKey]]", "[[ZwEnumerateValueKey]]", "[[ZwOpenKey]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwqueryvaluekey"
---

## 공식 설명

> The ZwQueryValueKey routine returns a value entry for a registry key.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `KeyHandle` | in | Handle to the key to read value entries from. | [[ZwCreateKey]], [[ZwOpenKey]] |
| `ValueName` | in | Pointer to the name of the value entry to obtain data for. |  |
| `KeyValueInformationClass` | in | A KEY_VALUE_INFORMATION_CLASS value that determines the type of information returned in the *KeyValueInformation* buffer. |  |
| `KeyValueInformation` | out, optional | Pointer to a caller-allocated buffer that receives the requested information. |  |
| `Length` | in | Specifies the size, in bytes, of the *KeyValueInformation* buffer. |  |
| `ResultLength` | out | Pointer to a variable that receives the size, in bytes, of the key information. |  |

## 반환값

ZwQueryValueKey returns STATUS_SUCCESS on success, or the appropriate error code on failure.

## 출처

- Microsoft Learn: [ZwQueryValueKey](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwqueryvaluekey)
