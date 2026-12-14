---
title: "RtlFindLongestRunClear"
ko: "가장 긴 클리어 비트 런 검색"
kind: function
summary: "RtlFindLongestRunClear 루틴은 지정한 비트맵 내에서 가장 큰 연속 clear 비트 범위를 검색한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfindlongestrunclear"
---

## 공식 설명

> The RtlFindLongestRunClear routine searches for the largest contiguous range of clear bits within a given bitmap.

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
| `StartingIndex` | out | Pointer to a variable in which the starting index of the longest clear run in the bitmap is returned. |  |

## 반환값

RtlFindLongestRunClear returns either the number of bits in the run beginning at StartingIndex, or zero if it cannot find a run of clear bits within the bitmap.

## 출처

- Microsoft Learn: [RtlFindLongestRunClear](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfindlongestrunclear)
