---
title: "RtlGetNonVolatileToken"
ko: "비휘발성 토큰 조회"
kind: function
summary: "RtlGetNonVolatileToken 루틴은 비휘발성 메모리 버퍼의 여러 속성을 가져와 NvToken 변수에 저장한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlgetnonvolatiletoken"
---

## 공식 설명

> The routine, RtlGetNonVolatileToken, gets various properties about a non-volatile memory buffer and stores them in the variable NvToken.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 최소 지원 | Windows 10, version 1703 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `NvBuffer` |  |  |  |
| `Size` |  |  |  |
| `NvToken` |  | information about the given non-volatile memory region which RtlGetNonVolatileToken had returned. |  |

## 반환값

The routine RtlGetNonVolatileToken returns one of the status codes: Return code Description STATUS_ACCESS_DENIED The caller had insufficient access rights to perform the requested action.

## 출처

- Microsoft Learn: [RtlGetNonVolatileToken](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlgetnonvolatiletoken)
