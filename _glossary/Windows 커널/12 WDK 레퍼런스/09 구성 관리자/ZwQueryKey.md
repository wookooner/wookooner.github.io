---
title: "ZwQueryKey"
ko: "레지스트리 키 정보 조회"
kind: function
summary: "ZwQueryKey 루틴은 레지스트리 키의 클래스와 하위 키의 개수 및 크기에 대한 정보를 제공한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Configuration Manager]]"
related: ["[[KEY_BASIC_INFORMATION]]", "[[KEY_CACHED_INFORMATION]]", "[[KEY_FULL_INFORMATION]]", "[[KEY_NAME_INFORMATION]]", "[[KEY_NODE_INFORMATION]]", "[[KEY_VIRTUALIZATION_INFORMATION]]", "[[ZwClose]]", "[[ZwEnumerateKey]]", "[[ZwOpenKey]]", "[[ZwCreateKey]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwquerykey"
---

## 공식 설명

> The ZwQueryKey routine provides information about the class of a registry key, and the number and sizes of its subkeys.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `KeyHandle` | in | Handle to the registry key to obtain information about. | [[ZwCreateKey]], [[ZwOpenKey]] |
| `KeyInformationClass` | in | Specifies a KEY_INFORMATION_CLASS value that determines the type of information returned in the *KeyInformation* buffer. |  |
| `KeyInformation` | out, optional | Pointer to a caller-allocated buffer that receives the requested information. |  |
| `Length` | in | Specifies the size, in bytes, of the *KeyInformation* buffer. |  |
| `ResultLength` | out | Pointer to a variable that receives the size, in bytes, of the requested key information. |  |

## 반환값

ZwQueryKey returns STATUS_SUCCESS on success, or the appropriate error code on failure.

## 출처

- Microsoft Learn: [ZwQueryKey](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwquerykey)
