---
title: "KeInvalidateRangeAllCaches"
ko: "범위 캐시 무효화"
kind: function
summary: "KeInvalidateRangeAllCaches 루틴은 모든 프로세서 캐시에서 지정한 가상 주소 범위를 플러시한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-keinvalidaterangeallcaches"
---

## 공식 설명

> The KeInvalidateRangeAllCaches routine flushes the specified virtual address range from all processor caches.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= DISPATCH_LEVEL |
| 최소 지원 | Available in Windows Vista and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `BaseAddress` |  |  |  |
| `Length` |  |  |  |

## 출처

- Microsoft Learn: [KeInvalidateRangeAllCaches](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-keinvalidaterangeallcaches)
