---
title: "ZwEnumerateValueKey"
ko: "레지스트리 값 항목 열거"
kind: function
summary: "ZwEnumerateValueKey 루틴은 열려 있는 키의 값 항목에 대한 정보를 가져온다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Configuration Manager]]"
related: ["[[KEY_VALUE_BASIC_INFORMATION]]", "[[KEY_VALUE_FULL_INFORMATION]]", "[[KEY_VALUE_PARTIAL_INFORMATION]]", "[[ZwClose]]", "[[ZwCreateKey]]", "[[ZwOpenKey]]", "[[ZwQueryValueKey]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwenumeratevaluekey"
---

## 공식 설명

> The ZwEnumerateValueKey routine gets information about the value entries of an open key.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `KeyHandle` | in | Handle to the registry key that you want to enumerate value entries for. | [[ZwCreateKey]], [[ZwOpenKey]] |
| `Index` | in | The zero-based index of the subkey that you want value information for. |  |
| `KeyValueInformationClass` | in | Specifies a KEY_VALUE_INFORMATION_CLASS value that determines the type of information returned in the *KeyValueInformation* buffer. |  |
| `KeyValueInformation` | out, optional | Pointer to a caller-allocated buffer that receives the requested information. |  |
| `Length` | in | Specifies the size, in bytes, of the *KeyValueInformation* buffer. |  |
| `ResultLength` | out | Pointer to a variable that receives the size, in bytes, of the value information. |  |

## 반환값

ZwEnumerateValueKey returns STATUS_SUCCESS on success, or the appropriate error code on failure.

## 출처

- Microsoft Learn: [ZwEnumerateValueKey](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwenumeratevaluekey)
