---
title: "ExFlushLookasideListEx"
ko: "lookaside 리스트 비우기(Ex)"
kind: function
summary: "ExFlushLookasideListEx 루틴은 지정한 lookaside 리스트의 모든 항목을 비우고 각 항목에 할당된 저장소를 해제한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exflushlookasidelistex"
---

## 공식 설명

> The ExFlushLookasideListEx routine flushes all entries from the specified lookaside list and frees the allocated storage for each entry.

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

- Microsoft Learn: [ExFlushLookasideListEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exflushlookasidelistex)
