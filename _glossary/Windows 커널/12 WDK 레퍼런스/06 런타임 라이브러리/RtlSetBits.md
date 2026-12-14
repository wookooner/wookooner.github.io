---
title: "RtlSetBits"
ko: "비트맵 범위 비트 설정"
kind: function
summary: "RtlSetBits 루틴은 지정한 비트맵 변수의 지정한 범위에 있는 모든 비트를 설정한다."
defined_in: "wdm.h · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode)"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlsetbits"
---

## 공식 설명

> The RtlSetBits routine sets all bits in a given range of a given bitmap variable.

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
| `StartingIndex` | in | Specifies the start of the bit range to be set. |  |
| `NumberToSet` | in | Specifies how many bits to set. |  |

## 반환값

None

## 출처

- Microsoft Learn: [RtlSetBits](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlsetbits)
