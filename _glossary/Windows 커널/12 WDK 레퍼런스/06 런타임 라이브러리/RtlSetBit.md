---
title: "RtlSetBit"
ko: "비트맵 비트 설정"
kind: function
summary: "RtlSetBit 루틴은 비트맵의 지정한 비트를 1로 설정한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlsetbit"
---

## 공식 설명

> The RtlSetBit routine sets the specified bit in a bitmap to one.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL (See Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows XP and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `BitMapHeader` | in | Pointer to the RTL_BITMAP structure that describes the bitmap. |  |
| `BitNumber` | in | Specifies the zero-based index of the bit within the bitmap. |  |

## 반환값

None

## 출처

- Microsoft Learn: [RtlSetBit](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlsetbit)
