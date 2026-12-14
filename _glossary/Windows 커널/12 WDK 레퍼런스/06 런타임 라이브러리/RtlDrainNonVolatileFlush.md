---
title: "RtlDrainNonVolatileFlush"
ko: "비휘발성 플러시 완료 대기"
kind: function
summary: "RtlDrainNonVolatileFlush 루틴은 RtlFlushNonVolatileMemory가 시작한 플러시가 끝날 때까지 기다린다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtldrainnonvolatileflush"
---

## 공식 설명

> The routine RtlDrainNonVolatileFlush waits for the flushes initiated by RtlFlushNonVolatileMemory to finish.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 최소 지원 | Windows 10, version 1703 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `NvToken` | in | A pointer to an opaque structure that has information about various properties of the non-volatile memory region which RtlGetNonVolatileToken had returned. |  |

## 반환값

The routine RtlDrainNonVolatileFlush returns one of the following: Return code Description STATUS_INVALID_PARAMETER NvToken is an invalid pointer or token.

## 출처

- Microsoft Learn: [RtlDrainNonVolatileFlush](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtldrainnonvolatileflush)
