---
title: "RtlFlushNonVolatileMemory"
ko: "비휘발성 메모리 플러시"
kind: function
summary: "RtlFlushNonVolatileMemory 루틴은 주어진 비휘발성 메모리 영역을 최적으로 플러시한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlflushnonvolatilememory"
---

## 공식 설명

> The routine RtlFlushNonVolatileMemory optimally flushes the given non-volatile memory region.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 최소 지원 | Windows 10, version 1703 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `NvToken` |  | information about various properties of the non-volatile memory region which RtlGetNonVolatileToken had returned. |  |
| `NvBuffer` |  | a file mapping object. |  |
| `Size` |  |  |  |
| `Flags` |  | Flags Meaning FLUSH_NV_MEMORY_IN_FLAG_NO_DRAIN Specifies that this routine does not need to wait for the flush to drain. |  |

## 반환값

The routine RtlFreeNonVolatileToken returns one of the status codes: Return code Description STATUS_INVALID_PARAMETER NvToken is an invalid pointer or token.

## 출처

- Microsoft Learn: [RtlFlushNonVolatileMemory](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlflushnonvolatilememory)
