---
title: "RtlWriteNonVolatileMemory"
ko: "비휘발성 메모리에 쓰기"
kind: function
summary: "RtlWriteNonVolatileMemory 루틴은 원본 버퍼의 내용을 비휘발성 대상 메모리 버퍼에 복사한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlwritenonvolatilememory"
---

## 공식 설명

> The routine RtlWriteNonVolatileMemory copies the contents of a source buffer to a non-volatile destination memory buffer.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 최소 지원 | Windows 10, version 1703 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `NvToken` |  | information about various properties of the non-volatile memory region which RtlGetNonVolatileToken had returned. |  |
| `NvDestination` |  |  |  |
| `Source` |  |  |  |
| `Size` |  |  |  |
| `Flags` |  |  |  |

## 반환값

The routine RtlWriteNonVolatileMemory returns one of the following: Return code Description STATUS_INVALID_PARAMETER NvToken is an invalid pointer or token.

## 출처

- Microsoft Learn: [RtlWriteNonVolatileMemory](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlwritenonvolatilememory)
