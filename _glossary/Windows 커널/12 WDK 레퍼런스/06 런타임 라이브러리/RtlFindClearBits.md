---
title: "RtlFindClearBits"
ko: "클리어 비트 범위 검색"
kind: function
summary: "RtlFindClearBits 루틴은 비트맵 내에서 요청한 크기의 clear 비트 범위를 검색한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
related: ["[[RtlAreBitsClear]]", "[[RtlFindClearBitsAndSet]]", "[[RtlFindFirstRunClear]]", "[[RtlFindLongestRunClear]]", "[[RtlFindSetBits]]", "[[RtlInitializeBitMap]]", "[[RtlNumberOfClearBits]]", "[[RtlFindNextForwardRunClear]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfindclearbits"
---

## 공식 설명

> The RtlFindClearBits routine searches for a range of clear bits of a requested size within a bitmap.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL (See Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `BitMapHeader` | in | A pointer to the RTL_BITMAP structure that describes the bitmap. | [[RtlInitializeBitMap]] |
| `NumberToFind` | in | Specifies how many contiguous clear bits will satisfy this request. |  |
| `HintIndex` | in | Specifies a zero-based bit position from which to start looking for a clear bit range of the given size. |  |

## 반환값

RtlFindClearBits either returns the zero-based starting bit index for a clear bit range of at least the requested size, or it returns 0xFFFFFFFF if it cannot find such a range within the given bitmap.

## 출처

- Microsoft Learn: [RtlFindClearBits](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfindclearbits)
