---
title: "RtlFlushNonVolatileMemoryRanges"
ko: "비휘발성 메모리 범위 플러시"
kind: function
summary: "RtlFlushNonVolatileMemoryRanges 루틴은 주어진 비휘발성 메모리 영역들을 최적으로 플러시한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlflushnonvolatilememoryranges"
---

## 공식 설명

> The routine RtlFlushNonVolatileMemoryRanges optimally flushes the given non-volatile memory regions.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 최소 지원 | Windows 10, version 1703 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `NvToken` |  | information about various properties of the non-volatile memory region which RtlGetNonVolatileToken had returned. |  |
| `NvRanges` |  |  |  |
| `NumRanges` |  |  |  |
| `Flags` |  |  |  |

## 반환값

The routine RtlFlushNonVolatileMemoryRanges returns one of the following: Return code Description STATUS_INVALID_PARAMETER NvToken is an invalid pointer or token.

## 출처

- Microsoft Learn: [RtlFlushNonVolatileMemoryRanges](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlflushnonvolatilememoryranges)
