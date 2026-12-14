---
title: "MmAllocateNonCachedMemory"
ko: "비캐시 메모리 할당"
kind: function
summary: "MmAllocateNonCachedMemory 루틴은 캐시되지 않고 캐시 정렬된 메모리의 가상 주소 범위를 할당한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Memory Manager]]"
related: ["[[MmAllocateContiguousMemory]]", "[[MmAllocateContiguousMemorySpecifyCache]]", "[[MmFreeNonCachedMemory]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmallocatenoncachedmemory"
---

## 공식 설명

> The MmAllocateNonCachedMemory routine allocates a virtual address range of non-cached and cache-aligned memory.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `NumberOfBytes` | in | Specifies the size in bytes of the range to be allocated. |  |

## 반환값

If the requested memory cannot be allocated, the return value is NULL.

## 출처

- Microsoft Learn: [MmAllocateNonCachedMemory](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmallocatenoncachedmemory)
