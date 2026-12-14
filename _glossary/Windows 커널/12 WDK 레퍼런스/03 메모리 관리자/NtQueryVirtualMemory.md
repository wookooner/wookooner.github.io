---
title: "NtQueryVirtualMemory"
ko: "가상 메모리 조회"
kind: function
summary: "NtQueryVirtualMemory 함수에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Memory Manager]]"
related: ["[[MEMORY_BASIC_INFORMATION]]", "[[MEMORY_INFORMATION_CLASS]]", "[[ZwQueryVirtualMemory]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntqueryvirtualmemory"
---

## 공식 설명

> Learn more about the NtQueryVirtualMemory function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ProcessHandle` | in | Handle for the process in whose context the pages to be queried reside. |  |
| `BaseAddress` | in, optional | The base address of the region of pages to be queried. |  |
| `MemoryInformationClass` | in | The memory information class about which to retrieve information. | [[MEMORY_INFORMATION_CLASS]] |
| `MemoryInformation` | out | Pointer to a buffer that receives the specified information. | [[MEMORY_BASIC_INFORMATION]] |
| `MemoryInformationLength` | in | Specifies the length, in bytes, of the buffer that *MemoryInformation* points to. |  |
| `ReturnLength` | out, optional | An optional pointer which, if specified, receives the number of bytes placed in the *MemoryInformation* buffer. |  |

## 반환값

Returns STATUS_SUCCESS if the call is successful.

## 출처

- Microsoft Learn: [NtQueryVirtualMemory](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntqueryvirtualmemory)
