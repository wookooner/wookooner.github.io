---
title: "PsCreateSiloContext"
ko: "Silo 컨텍스트 생성"
kind: function
summary: "이 루틴은 Silo에 삽입될 객체를 생성한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Process Manager]]"
related: ["[[POOL_TYPE]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pscreatesilocontext"
---

## 공식 설명

> This routine creates an object that will be inserted in a Silo.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 최소 지원 | Windows 10, version 1607 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Silo` | in | A pointer to a silo. |  |
| `Size` | in | The size, in bytes, of the portion of the object defined by the caller. |  |
| `PoolType` | in | The type of pool to allocate from. | [[POOL_TYPE]], [[POOL_TYPE]] |
| `ContextCleanupCallback` | in, optional | A pointer to a SILO_CONTEXT_CLEANUP_CALLBACK callback function. |  |
| `ReturnedSiloContext` |  |  |  |

## 반환값

The following NT status codes are returned. | Return code | Description | |--|--| | STATUS_INSUFFICIENT_RESOURCES | The routine encountered a pool allocation failure.

## 출처

- Microsoft Learn: [PsCreateSiloContext](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pscreatesilocontext)
