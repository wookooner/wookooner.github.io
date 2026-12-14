---
title: "RtlTestBit"
ko: "비트맵 비트 값 확인"
kind: function
summary: "RtlTestBit 루틴은 비트맵에 있는 비트의 값을 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtltestbit"
---

## 공식 설명

> The RtlTestBit routine returns the value of a bit in a bitmap.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows XP and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `BitMapHeader` | in | Pointer to the RTL_BITMAP structure that describes the bitmap. |  |
| `BitNumber` | in | Specifies the zero-based index of the bit within the bitmap. |  |

## 반환값

RtlTestBit returns the value of the bit that the BitNumber parameter points to.

## 출처

- Microsoft Learn: [RtlTestBit](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtltestbit)
