---
title: "RtlNumberOfSetBits"
ko: "설정 비트 개수 반환"
kind: function
summary: "RtlNumberOfSetBits 루틴은 지정한 비트맵 변수에서 set 비트의 개수를 반환한다."
defined_in: "wdm.h · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode)"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlnumberofsetbits"
---

## 공식 설명

> The RtlNumberOfSetBits routine returns a count of the set bits in a given bitmap variable.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL (See Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode) |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `BitMapHeader` | in | A pointer to the RTL_BITMAP structure that describes the bitmap. |  |

## 반환값

RtlNumberOfSetBits returns a count of the bits that are currently set.

## 출처

- Microsoft Learn: [RtlNumberOfSetBits](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlnumberofsetbits)
