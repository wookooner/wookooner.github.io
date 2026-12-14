---
title: "ZwFreeVirtualMemory"
ko: "가상 메모리 해제"
kind: function
summary: "ZwFreeVirtualMemory 루틴은 지정한 프로세스의 가상 주소 공간 내 페이지 영역을 해제하거나 디커밋하거나 둘 다 수행한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Memory Manager]]"
related: ["[[ZwAllocateVirtualMemory]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwfreevirtualmemory"
---

## 공식 설명

> The ZwFreeVirtualMemory routine releases, decommits, or both, a region of pages within the virtual address space of a specified process.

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
| `BaseAddress` | in, out | A pointer to a variable that will receive the virtual address of the freed region of pages. | [[ZwAllocateVirtualMemory]] |
| `RegionSize` | in, out | A pointer to a variable that will receive the actual size, in bytes, of the freed region of pages. | [[ZwAllocateVirtualMemory]] |
| `FreeType` | in | A bitmask that contains flags that describe the type of free operation that ZwFreeVirtualMemory will perform for the specified region of pages. | [[ZwAllocateVirtualMemory]] |

## 반환값

ZwFreeVirtualMemory returns either STATUS_SUCCESS or an error status code.

## 출처

- Microsoft Learn: [ZwFreeVirtualMemory](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwfreevirtualmemory)
