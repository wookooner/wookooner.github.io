---
title: "RtlClearAllBits"
ko: "비트맵 전체 비트 클리어"
kind: function
summary: "RtlClearAllBits 루틴은 지정한 비트맵 변수의 모든 비트를 0으로 설정한다."
defined_in: "wdm.h · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode)"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlclearallbits"
---

## 공식 설명

> The RtlClearAllBits routine sets all bits in a given bitmap variable to zero.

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

None

## 출처

- Microsoft Learn: [RtlClearAllBits](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlclearallbits)
