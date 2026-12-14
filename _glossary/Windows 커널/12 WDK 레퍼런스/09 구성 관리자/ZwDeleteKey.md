---
title: "ZwDeleteKey"
ko: "레지스트리 키 삭제"
kind: function
summary: "ZwDeleteKey 루틴은 열려 있는 키를 레지스트리에서 삭제한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Configuration Manager]]"
related: ["[[ZwCreateKey]]", "[[ZwOpenKey]]", "[[ZwClose]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwdeletekey"
---

## 공식 설명

> The ZwDeleteKey routine deletes an open key from the registry.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `KeyHandle` | in | Handle to the registry key to be deleted. | [[ZwCreateKey]], [[ZwOpenKey]] |

## 반환값

ZwDeleteKey returns an NTSTATUS value.

## 출처

- Microsoft Learn: [ZwDeleteKey](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwdeletekey)
