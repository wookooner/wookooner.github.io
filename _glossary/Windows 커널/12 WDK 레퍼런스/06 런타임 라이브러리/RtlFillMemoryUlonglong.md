---
title: "RtlFillMemoryUlonglong"
ko: "메모리를 ULONGLONG 값으로 채움"
kind: function
summary: "RtlFillMemoryUlonglong 루틴은 주어진 메모리 범위를 주어진 ULONGLONG 값의 하나 이상의 반복으로 채운다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlfillmemoryulonglong"
---

## 공식 설명

> The RtlFillMemoryUlonglong routine fills a given range of memory with one or more repetitions of a given ULONGLONG value.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | See Remarks section. |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | For AMD64 systems, Windows 2000. For non-AMD64 systems, Windows 7. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Destination` | out | Pointer to the start of the range of memory to be filled. |  |
| `Length` | in | Number of bytes to fill. |  |
| `Pattern` | in | ULONGLONG value with which to fill the range starting at Destination and extending for Length bytes. |  |

## 출처

- Microsoft Learn: [RtlFillMemoryUlonglong](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlfillmemoryulonglong)
