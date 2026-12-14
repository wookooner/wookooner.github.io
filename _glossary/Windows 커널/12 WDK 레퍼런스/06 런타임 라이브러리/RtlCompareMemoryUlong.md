---
title: "RtlCompareMemoryUlong"
ko: "ULONG 패턴 일치 바이트 수"
kind: function
summary: "RtlCompareMemoryUlong 루틴은 메모리 블록에서 지정한 패턴과 일치하는 바이트 수를 반환한다."
defined_in: "ntifs.h · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode)"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlcomparememoryulong"
---

## 공식 설명

> The RtlCompareMemoryUlong routine returns how many bytes in a block of memory match a specified pattern.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | Any level (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode) |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Source` | in | Pointer to a block of memory. |  |
| `Length` | in | Number of bytes over which the comparison should be done. |  |
| `Pattern` | in | Pattern to be compared byte by byte, repeatedly, through the specified memory range. |  |

## 반환값

RtlCompareMemoryUlong returns the number of bytes that were compared and found to be equal.

## 출처

- Microsoft Learn: [RtlCompareMemoryUlong](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlcomparememoryulong)
