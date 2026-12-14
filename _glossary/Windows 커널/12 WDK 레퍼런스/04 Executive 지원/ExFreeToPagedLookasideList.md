---
title: "ExFreeToPagedLookasideList"
ko: "페이지 lookaside로 반환"
kind: function
summary: "ExFreeToPagedLookasideList 루틴은 페이지 가능 항목을 지정한 lookaside 리스트 또는 페이지 풀로 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exfreetopagedlookasidelist"
---

## 공식 설명

> The ExFreeToPagedLookasideList routine returns a pageable entry to the given lookaside list or to paged pool.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Lookaside` | in, out | A pointer to the PAGED_LOOKASIDE_LIST structure for the lookaside list, which the caller already initialized with ExInitializePagedLookasideList, which the caller already initialized with ExInitializePagedLookasideList. |  |
| `Entry` | in | A pointer to the entry to be freed. |  |

## 출처

- Microsoft Learn: [ExFreeToPagedLookasideList](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exfreetopagedlookasidelist)
