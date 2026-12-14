---
title: "ExDeleteNPagedLookasideList"
ko: "비페이지 lookaside 삭제"
kind: function
summary: "ExDeleteNPagedLookasideList 루틴은 비페이지 lookaside 리스트를 제거한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exdeletenpagedlookasidelist"
---

## 공식 설명

> The ExDeleteNPagedLookasideList routine destroys a nonpaged lookaside list.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Lookaside` | in, out | A pointer to the NPAGED_LOOKASIDE_LIST structure for the lookaside list, which the caller originally set up with ExInitializeNPagedLookasideList. |  |

## 출처

- Microsoft Learn: [ExDeleteNPagedLookasideList](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exdeletenpagedlookasidelist)
