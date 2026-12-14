---
title: "RtlNumberOfClearBits"
ko: "클리어 비트 개수 반환"
kind: function
summary: "RtlNumberOfClearBits 루틴은 지정한 비트맵 변수에서 clear 비트의 개수를 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlnumberofclearbits"
---

## 공식 설명

> The RtlNumberOfClearBits routine returns a count of the clear bits in a given bitmap variable.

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

## 반환값

RtlNumberOfClearBits returns the number of bits that are currently clear.

## 출처

- Microsoft Learn: [RtlNumberOfClearBits](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlnumberofclearbits)
