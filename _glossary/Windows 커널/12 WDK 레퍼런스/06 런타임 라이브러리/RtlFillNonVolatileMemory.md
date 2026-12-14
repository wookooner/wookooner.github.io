---
title: "RtlFillNonVolatileMemory"
ko: "비휘발성 메모리 채우기"
kind: function
summary: "비휘발성 대상 버퍼를 지정한 값으로 채운다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlfillnonvolatilememory"
---

## 공식 설명

> Fills the non-volatile destination buffer with the given value.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | DPC_LEVEL |
| 최소 지원 | Windows 10, version 1903 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `NvToken` |  |  |  |
| `NvDestination` |  |  |  |
| `Size` |  |  |  |
| `Value` |  |  |  |
| `Flags` |  | \| Flags \| Meaning \| \|---\|---\| \| FILL_NV_MEMORY_FLAG_FLUSH \| Set the provided value, then flush the destination range. |  |

## 반환값

The routine returns one of the status codes: Return code Description STATUS_INVALID_PARAMETER NvToken is an invalid pointer or token.

## 출처

- Microsoft Learn: [RtlFillNonVolatileMemory](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlfillnonvolatilememory)
