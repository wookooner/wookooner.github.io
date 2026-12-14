---
title: "NtFreeVirtualMemory"
ko: "가상 메모리 해제"
kind: function
summary: "NtFreeVirtualMemory 루틴에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Memory Manager]]"
related: ["[[NtAllocateVirtualMemory]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntfreevirtualmemory"
---

## 공식 설명

> Learn more about the NtFreeVirtualMemory routine.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ProcessHandle` | in | A handle for the process in whose context the pages to be freed reside. |  |
| `BaseAddress` | in, out | A pointer to a variable that will receive the base virtual address of the freed region of pages. | [[NtAllocateVirtualMemory]] |
| `RegionSize` | in, out | A pointer to a variable that will receive the actual size, in bytes, of the freed region of pages. | [[NtAllocateVirtualMemory]] |
| `FreeType` | in | A bitmask containing flags that describe the type of free operation that NtFreeVirtualMemory will perform for the specified region of pages. | [[NtAllocateVirtualMemory]] |

## 반환값

NtFreeVirtualMemory returns either STATUS_SUCCESS or an error status code.

## 출처

- Microsoft Learn: [NtFreeVirtualMemory](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntfreevirtualmemory)
