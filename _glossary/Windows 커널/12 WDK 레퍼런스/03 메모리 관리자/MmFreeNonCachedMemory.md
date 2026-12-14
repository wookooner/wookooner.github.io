---
title: "MmFreeNonCachedMemory"
ko: "비캐시 메모리 해제"
kind: function
summary: "MmFreeNonCachedMemory 루틴은 MmAllocateNonCachedMemory 루틴이 할당한 비캐시 메모리 범위를 해제한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmfreenoncachedmemory"
---

## 공식 설명

> The MmFreeNonCachedMemory routine releases a range of noncached memory that was allocated by the MmAllocateNonCachedMemory routine.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `BaseAddress` | in | Pointer to the virtual address of the memory to be freed. |  |
| `NumberOfBytes` | in | Specifies the size of the range to be freed. |  |

## 출처

- Microsoft Learn: [MmFreeNonCachedMemory](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmfreenoncachedmemory)
