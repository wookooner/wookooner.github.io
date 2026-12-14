---
title: "ExFreeToLookasideListEx"
ko: "lookaside 리스트로 반환(Ex)"
kind: function
summary: "ExFreeToLookasideListEx 루틴은 lookaside 리스트에 항목을 삽입하며, 리스트가 가득 찬 경우 해당 항목에 할당된 저장소를 해제한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exfreetolookasidelistex"
---

## 공식 설명

> The ExFreeToLookasideListEx routine inserts an entry into a lookaside list, or, if the list is full, frees the allocated storage for the entry.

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
| `Entry` | in | A pointer to the lookaside-list entry that is being freed. |  |

## 출처

- Microsoft Learn: [ExFreeToLookasideListEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exfreetolookasidelistex)
