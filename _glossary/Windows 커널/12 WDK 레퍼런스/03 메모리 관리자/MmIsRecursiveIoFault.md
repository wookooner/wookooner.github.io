---
title: "MmIsRecursiveIoFault"
ko: "재귀적 I/O 폴트 여부 확인"
kind: function
summary: "MmIsRecursiveIoFault 루틴은 현재 페이지 폴트가 I/O 작업 중에 발생하고 있는지 판별한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-mmisrecursiveiofault"
---

## 공식 설명

> The MmIsRecursiveIoFault routine determines whether the current page fault is occurring during an I/O operation.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 반환값

MmIsRecursiveIoFault returns TRUE if a file system I/O operation is in progress for the current thread, FALSE otherwise.

## 출처

- Microsoft Learn: [MmIsRecursiveIoFault](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-mmisrecursiveiofault)
