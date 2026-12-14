---
title: "RtlFindSetBits"
ko: "설정 비트 범위 검색"
kind: function
summary: "RtlFindSetBits 루틴은 비트맵 내에서 요청한 크기의 set 비트 범위를 검색한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfindsetbits"
---

## 공식 설명

> The RtlFindSetBits routine searches for a range of set bits of a requested size within a bitmap.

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
| `NumberToFind` | in | Specifies how many contiguous set bits will satisfy this request. |  |
| `HintIndex` | in | Specifies a zero-based bit position around which to start looking for a set bit range of the given size. |  |

## 반환값

RtlFindSetBits either returns the zero-based starting bit index for a set bit range of the requested size, or it returns 0xFFFFFFFF if it cannot find such a range within the given bitmap variable.

## 출처

- Microsoft Learn: [RtlFindSetBits](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfindsetbits)
