---
title: "ZwQueryVirtualMemory"
ko: "가상 메모리 영역 조회"
kind: function
summary: "ZwQueryVirtualMemory 루틴은 대상 프로세스의 가상 주소 공간 내 페이지 영역의 상태, 보호 및 유형을 확인한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Memory Manager]]"
related: ["[[NtQueryVirtualMemory]]", "[[MEMORY_INFORMATION_CLASS]]", "[[MEMORY_BASIC_INFORMATION]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwqueryvirtualmemory"
---

## 공식 설명

> The ZwQueryVirtualMemory routine determines the state, protection, and type of a region of pages within the virtual address space of the subject process.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 10 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ProcessHandle` | in | A handle for the process in whose context the pages to be queried reside. |  |
| `BaseAddress` | in, optional | The base address of the region of pages to be queried. |  |
| `MemoryInformationClass` | in | The memory information class about which to retrieve information. | [[MEMORY_INFORMATION_CLASS]] |
| `MemoryInformation` | out | A pointer to a buffer that receives the specified information. | [[MEMORY_BASIC_INFORMATION]] |
| `MemoryInformationLength` | in | Specifies the length in bytes of the memory information buffer. |  |
| `ReturnLength` | out, optional | An optional pointer which, if specified, receives the number of bytes placed in the memory information buffer. |  |

## 반환값

Returns STATUS_SUCCESS if the call is successful.

## 출처

- Microsoft Learn: [ZwQueryVirtualMemory](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwqueryvirtualmemory)
