---
title: "RtlInitializeBitMap"
ko: "비트맵 변수 헤더 초기화"
kind: function
summary: "RtlInitializeBitMap 루틴은 비트맵 변수의 헤더를 초기화한다."
defined_in: "wdm.h · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode)"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlinitializebitmap"
---

## 공식 설명

> The RtlInitializeBitMap routine initializes the header of a bitmap variable.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any IRQL if BitMapHeader is memory-resident; <= APC_LEVEL if BitMapHeader is pageable or on Windows 7 and earlier |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode) |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `BitMapHeader` | out | Pointer to an empty RTL_BITMAP structure. |  |
| `BitMapBuffer` | in | Pointer to caller-allocated memory for the bitmap itself. |  |
| `SizeOfBitMap` | in | Specifies the number of bits in the bitmap. |  |

## 반환값

None

## 출처

- Microsoft Learn: [RtlInitializeBitMap](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlinitializebitmap)
