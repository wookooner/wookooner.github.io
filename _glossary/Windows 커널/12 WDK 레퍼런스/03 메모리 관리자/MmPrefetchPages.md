---
title: "MmPrefetchPages"
ko: "페이지 프리페치"
kind: function
summary: "MmPrefetchPages 루틴은 보조 저장소에서 페이지 그룹을 최적의 방식으로 읽는다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Memory Manager]]"
related: ["[[ZwCreateSection]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-mmprefetchpages"
---

## 공식 설명

> The MmPrefetchPages routine reads groups of pages from secondary storage in the optimal fashion.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `NumberOfLists` | in | The number of read-lists in the array passed in the *ReadLists* parameter. |  |
| `ReadLists` | in | A pointer to an array of read-lists to be prefetched. |  |

## 반환값

MmPrefetchPages returns STATUS_SUCCESS or an appropriate error status representing the final completion status of the operation.

## 출처

- Microsoft Learn: [MmPrefetchPages](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-mmprefetchpages)
