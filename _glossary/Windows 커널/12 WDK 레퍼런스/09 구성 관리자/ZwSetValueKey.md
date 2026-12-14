---
title: "ZwSetValueKey"
ko: "레지스트리 값 항목 설정"
kind: function
summary: "ZwSetValueKey 루틴은 레지스트리 키의 값 항목을 만들거나 바꾼다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Configuration Manager]]"
related: ["[[ZwClose]]", "[[ZwCreateKey]]", "[[ZwFlushKey]]", "[[ZwOpenKey]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwsetvaluekey"
---

## 공식 설명

> The ZwSetValueKey routine creates or replaces a registry key's value entry.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `KeyHandle` | in | Handle to the registry key to write a value entry for. | [[ZwCreateKey]], [[ZwOpenKey]] |
| `ValueName` | in | Pointer to the name of the value entry for which the data is to be written. |  |
| `TitleIndex` | in, optional | This parameter is reserved. |  |
| `Type` | in | One of the following system-defined types of data to write: \| *Type* value \| Meaning \| \|---\|---\| \| REG_BINARY \| Binary data in any form. \| \| REG_DWORD \| A 4-byte numerical value. \| \| REG_DWORD_LITTLE_ENDIAN \| A 4-byte… |  |
| `Data` | in, optional | Pointer to a caller-allocated buffer that contains the data for the value entry. |  |
| `DataSize` | in | Specifies the size, in bytes, of the *Data* buffer. |  |

## 반환값

ZwSetValueKey returns STATUS_SUCCESS if the operation succeeds.

## 출처

- Microsoft Learn: [ZwSetValueKey](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwsetvaluekey)
