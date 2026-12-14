---
title: "RtlCheckBit"
ko: "비트맵의 특정 비트 확인"
kind: function
summary: "RtlCheckBit 루틴은 지정한 비트맵 변수의 특정 비트가 clear인지 set인지 판단한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlcheckbit"
---

## 공식 설명

> The RtlCheckBit routine determines whether a particular bit in a given bitmap variable is clear or set.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL (see Remarks section) |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `BitMapHeader` | in | A pointer to the RTL_BITMAP structure that describes the bitmap. |  |
| `BitPosition` | in | Specifies which bit to check. |  |

## 반환값

RtlCheckBit returns zero if the given bit is clear, or one if the given bit is set.

## 출처

- Microsoft Learn: [RtlCheckBit](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlcheckbit)
