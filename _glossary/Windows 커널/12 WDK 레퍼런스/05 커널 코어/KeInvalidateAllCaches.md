---
title: "KeInvalidateAllCaches"
ko: "모든 캐시 무효화"
kind: function
summary: "KeInvalidateAllCaches 루틴은 모든 프로세서 캐시를 플러시한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-keinvalidateallcaches"
---

## 공식 설명

> The KeInvalidateAllCaches routine flushes all processor caches.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows Server 2003 and later versions of Windows. |

## 반환값

KeInvalidateAllCaches returns a value that is reserved for system use.

## 출처

- Microsoft Learn: [KeInvalidateAllCaches](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-keinvalidateallcaches)
