---
title: "RtlFindNextForwardRunClear"
ko: "순방향 다음 클리어 런 검색"
kind: function
summary: "RtlFindNextForwardRunClear 루틴은 지정한 인덱스 위치에서 시작하여 지정한 비트맵 변수에서 다음 clear 비트 런을 검색한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfindnextforwardrunclear"
---

## 공식 설명

> The RtlFindNextForwardRunClear routine searches a given bitmap variable for the next clear run of bits, starting from the specified index position.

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
| `FromIndex` | in | Specifies a zero-based bit position at which to start looking for a clear run of bits. |  |
| `StartingRunIndex` | out | Pointer to a variable in which the starting index of the clear run found in the bitmap is returned. |  |

## 반환값

RtlFindNextForwardRunClear returns either the number of bits in the run beginning at StartingRunIndex, or zero if it cannot find a run of clear bits following FromIndex in the bitmap.

## 출처

- Microsoft Learn: [RtlFindNextForwardRunClear](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfindnextforwardrunclear)
