---
title: "RtlFindLastBackwardRunClear"
ko: "역방향 이전 클리어 런 검색"
kind: function
summary: "RtlFindLastBackwardRunClear 루틴은 지정한 인덱스 위치에서 시작하여 지정한 비트맵에서 앞쪽의 clear 비트 런을 검색한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfindlastbackwardrunclear"
---

## 공식 설명

> The RtlFindLastBackwardRunClear routine searches a given bitmap for the preceding clear run of bits, starting from the specified index position.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `BitMapHeader` | in | A pointer to the RTL_BITMAP structure that describes the bitmap. |  |
| `FromIndex` | in | Specifies a zero-based bit position at which to start looking for a clear run of bits. |  |
| `StartingRunIndex` | out | Pointer to a variable in which the starting index of the clear run found in the bitmap is returned. |  |

## 반환값

RtlFindLastBackwardRunClear returns the number of bits in the run beginning at StartingRunIndex, or zero if it cannot find a run of clear bits preceding FromIndex in the bitmap.

## 출처

- Microsoft Learn: [RtlFindLastBackwardRunClear](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfindlastbackwardrunclear)
