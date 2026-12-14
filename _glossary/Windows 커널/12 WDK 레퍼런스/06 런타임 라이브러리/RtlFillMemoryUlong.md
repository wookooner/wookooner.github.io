---
title: "RtlFillMemoryUlong"
ko: "메모리를 ULONG 값으로 채움"
kind: function
summary: "RtlFillMemoryUlong 루틴은 지정한 메모리 범위를 ULONG 값의 하나 이상의 반복으로 채운다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlfillmemoryulong"
---

## 공식 설명

> The RtlFillMemoryUlong routine fills the specified range of memory with one or more repetitions of a ULONG value.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | See Remarks section. |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Destination` | out | Pointer to a block of memory to be filled. |  |
| `Length` | in | Length in bytes of the memory to fill. |  |
| `Pattern` | in | ULONG value with which to fill the memory block. |  |

## 출처

- Microsoft Learn: [RtlFillMemoryUlong](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlfillmemoryulong)
