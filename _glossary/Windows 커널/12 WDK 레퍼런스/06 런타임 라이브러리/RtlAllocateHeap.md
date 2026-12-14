---
title: "RtlAllocateHeap"
ko: "힙에서 메모리 할당"
kind: function
summary: "RtlAllocateHeap 루틴은 힙에서 메모리 블록을 할당한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
related: ["[[RtlCreateHeap]]", "[[RtlDestroyHeap]]", "[[RtlFreeHeap]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlallocateheap"
---

## 공식 설명

> The RtlAllocateHeap routine allocates a block of memory from a heap.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `HeapHandle` | in | Handle for a private heap from which the memory will be allocated. | [[RtlCreateHeap]] |
| `Flags` | in, optional | Controllable aspects of heap allocation. | [[RtlCreateHeap]] |
| `Size` | in | Number of bytes to be allocated. | [[RtlCreateHeap]] |

## 반환값

If the call to RtlAllocateHeap succeeds, the return value is a pointer to the newly-allocated block.

## 출처

- Microsoft Learn: [RtlAllocateHeap](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlallocateheap)
