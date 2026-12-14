---
title: "ZwEnumerateKey"
ko: "레지스트리 하위 키 열거"
kind: function
summary: "ZwEnumerateKey 루틴은 열려 있는 레지스트리 키의 하위 키에 대한 정보를 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Configuration Manager]]"
related: ["[[KEY_BASIC_INFORMATION]]", "[[KEY_FULL_INFORMATION]]", "[[KEY_NODE_INFORMATION]]", "[[RtlCheckRegistryKey]]", "[[RtlCreateRegistryKey]]", "[[RtlDeleteRegistryValue]]", "[[RtlQueryRegistryValues]]", "[[RtlWriteRegistryValue]]", "[[ZwCreateKey]]", "[[ZwEnumerateValueKey]]", "[[ZwOpenKey]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwenumeratekey"
---

## 공식 설명

> The ZwEnumerateKey routine returns information about a subkey of an open registry key.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `KeyHandle` | in | Handle to the registry key that contains the subkeys to be enumerated. | [[ZwCreateKey]], [[ZwOpenKey]] |
| `Index` | in | The index of the subkey that you want information for. |  |
| `KeyInformationClass` | in | Specifies a KEY_INFORMATION_CLASS enumeration value that determines the type of information to be received by the *KeyInformation* buffer. |  |
| `KeyInformation` | out, optional | Pointer to a caller-allocated buffer that receives the requested information. |  |
| `Length` | in | Specifies the size, in bytes, of the *KeyInformation* buffer. |  |
| `ResultLength` | out | Pointer to a variable that receives the size, in bytes, of the registry-key information. |  |

## 반환값

ZwEnumerateKey returns STATUS_SUCCESS on success, or the appropriate NTSTATUS error code on failure.

## 출처

- Microsoft Learn: [ZwEnumerateKey](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwenumeratekey)
