---
title: "ZwDeleteValueKey"
ko: "레지스트리 값 항목 삭제"
kind: function
summary: "ZwDeleteValueKey 루틴은 레지스트리의 열려 있는 키에서 이름이 일치하는 값 항목을 삭제하며, 해당 항목이 없으면 오류를 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Configuration Manager]]"
related: ["[[ZwCreateKey]]", "[[ZwDeleteKey]]", "[[ZwEnumerateValueKey]]", "[[ZwOpenKey]]", "[[ZwQueryValueKey]]", "[[ZwSetValueKey]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwdeletevaluekey"
---

## 공식 설명

> The ZwDeleteValueKey routine deletes a value entry matching a name from an open key in the registry. If no such entry exists, an error is returned.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `KeyHandle` | in | The handle to the registry key containing the value entry of interest. | [[ZwCreateKey]], [[ZwOpenKey]] |
| `ValueName` | in | Pointer to a UNICODE_STRING structure that contains the name of the value entry to delete. |  |

## 반환값

ZwDeleteValueKey returns STATUS_SUCCESS or an appropriate error status representing the final completion status of the operation.

## 출처

- Microsoft Learn: [ZwDeleteValueKey](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwdeletevaluekey)
