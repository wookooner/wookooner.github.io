---
title: "RtlFreeNonVolatileToken"
ko: "비휘발성 토큰 해제"
kind: function
summary: "RtlFreeNonVolatileToken 루틴은 RtlGetNonVolatileToken 호출이 성공하여 제공한 불투명 NvToken에 대한 정리 함수이다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlfreenonvolatiletoken"
---

## 공식 설명

> The routine RtlFreeNonVolatileToken is a cleanup function for the opaque NvToken which is given by a successful call to RtlGetNonVolatileToken.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 최소 지원 | Windows 10, version 1703 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `NvToken` | in | A pointer to an opaque structure that has information about various properties of the non-volatile memory region which RtlGetNonVolatileToken had returned. |  |

## 반환값

The routine RtlFreeNonVolatileToken returns one of the status codes: Return code Description STATUS_INVALID_PARAMETER NvToken is an invalid pointer or token.

## 출처

- Microsoft Learn: [RtlFreeNonVolatileToken](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlfreenonvolatiletoken)
