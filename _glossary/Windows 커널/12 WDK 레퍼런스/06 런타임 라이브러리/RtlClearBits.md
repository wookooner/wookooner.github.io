---
title: "RtlClearBits"
ko: "비트맵 비트 범위 클리어"
kind: function
summary: "RtlClearBits 루틴은 비트맵의 지정한 비트 범위에 있는 모든 비트를 0으로 설정한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlclearbits"
---

## 공식 설명

> The RtlClearBits routine sets all bits in the specified range of bits in the bitmap to zero.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL (See Remarks section.) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `BitMapHeader` | in | A pointer to the RTL_BITMAP structure that describes the bitmap. |  |
| `StartingIndex` | in | The index of the first bit in the bit range that is to be cleared. |  |
| `NumberToClear` | in | Specifies how many bits to clear. |  |

## 반환값

This routine does not return a value.

## 출처

- Microsoft Learn: [RtlClearBits](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlclearbits)
