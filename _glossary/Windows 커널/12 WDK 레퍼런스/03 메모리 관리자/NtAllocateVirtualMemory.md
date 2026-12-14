---
title: "NtAllocateVirtualMemory"
ko: "가상 메모리 할당"
kind: function
summary: "NtAllocateVirtualMemory 루틴에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Memory Manager]]"
related: ["[[NtFreeVirtualMemory]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntallocatevirtualmemory"
---

## 공식 설명

> Learn more about the NtAllocateVirtualMemory routine.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ProcessHandle` | in | A handle for the process for which the mapping should be done. |  |
| `BaseAddress` | in, out | A pointer to a variable that will receive the base address of the allocated region of pages. |  |
| `ZeroBits` | in | The number of high-order address bits that must be zero in the base address of the section view. |  |
| `RegionSize` | in, out | A pointer to a variable that will receive the actual size, in bytes, of the allocated region of pages. |  |
| `AllocationType` | in | A bitmask containing flags that specify the type of allocation to be performed for the specified region of pages. |  |
| `Protect` | in | A bitmask containing page protection flags that specify the protection desired for the committed region of pages. |  |

## 반환값

NtAllocateVirtualMemory returns either STATUS_SUCCESS or an error status code.

## 출처

- Microsoft Learn: [NtAllocateVirtualMemory](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntallocatevirtualmemory)
