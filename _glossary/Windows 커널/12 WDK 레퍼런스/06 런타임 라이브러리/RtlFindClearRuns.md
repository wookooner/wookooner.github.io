---
title: "RtlFindClearRuns"
ko: "클리어 비트 런 검색"
kind: function
summary: "RtlFindClearRuns 루틴은 지정한 비트맵 내에서 지정한 개수의 clear 비트 런(run)을 찾는다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfindclearruns"
---

## 공식 설명

> The RtlFindClearRuns routine finds the specified number of runs of clear bits within a given bitmap.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL (See Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `BitMapHeader` | in | A pointer to the RTL_BITMAP structure that describes the bitmap. |  |
| `RunArray` | out | Pointer to the first element in a caller-allocated array for the bit position and length of each clear run found in the given bitmap variable. |  |
| `SizeOfRunArray` | in | Specifies the maximum number of clear runs to satisfy this request. |  |
| `LocateLongestRuns` | in | If TRUE, specifies that the routine is to search the entire bitmap for the longest clear runs it can find. |  |

## 반환값

RtlFindClearRuns returns the number of clear runs found.

## 출처

- Microsoft Learn: [RtlFindClearRuns](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfindclearruns)
