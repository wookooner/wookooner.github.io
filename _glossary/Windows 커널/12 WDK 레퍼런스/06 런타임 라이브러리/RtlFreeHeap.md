---
title: "RtlFreeHeap"
ko: "힙 메모리 블록 해제"
kind: function
summary: "RtlFreeHeap 루틴은 RtlAllocateHeap으로 힙에서 할당된 메모리 블록을 해제한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlfreeheap"
---

## 공식 설명

> The RtlFreeHeap routine frees a memory block that was allocated from a heap by RtlAllocateHeap.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting in Windows XP. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `HeapHandle` | in | A handle for the heap whose memory block is to be freed. |  |
| `Flags` | in, optional | A set of flags that controls aspects of freeing a memory block. |  |
| `BaseAddress` |  |  |  |

## 반환값

RtlFreeHeap returns TRUE if the block was freed successfully; FALSE otherwise.

## 출처

- Microsoft Learn: [RtlFreeHeap](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlfreeheap)
