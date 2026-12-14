---
title: "ExDeleteLookasideListEx"
ko: "lookaside 리스트 삭제(Ex)"
kind: function
summary: "ExDeleteLookasideListEx 루틴은 lookaside 리스트를 삭제한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exdeletelookasidelistex"
---

## 공식 설명

> The ExDeleteLookasideListEx routine deletes a lookaside list.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows Vista and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Lookaside` | in, out | A pointer to a LOOKASIDE_LIST_EX structure that describes a lookaside list. |  |

## 출처

- Microsoft Learn: [ExDeleteLookasideListEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exdeletelookasidelistex)
