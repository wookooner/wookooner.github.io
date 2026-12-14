---
title: "RtlMoveVolatileMemory"
ko: "이동 보장 메모리 이동"
kind: function
summary: "복사 작업이 반드시 수행되어야 하고 Source와 Destination 버퍼가 겹치는 경우를 처리해야 하는 상황에서 RtlMoveMemory와 같은 동작을 제공한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Run-Time Library]]"
related: ["[[RtlCopyVolatileMemory]]", "[[RtlMoveMemory]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlmovevolatilememory"
---

## 공식 설명

> Provides RtlMoveMemory behavior in situations where the developer needs to be sure that the copy operation occurs and handles cases where the *Source* and *Destination* buffer overlap.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 라이브러리 | volatileaccessk.lib (Kernel mode), volatileaccessu.lib (User mode) |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Destination` | out | A pointer to the starting address of the copied block's destination. |  |
| `Source` | in | A pointer to the starting address of the block of memory to copy. |  |
| `Length` | in | The size of the block of memory to copy, in bytes. |  |

## 반환값

Returns the value of *Destination*.

## 출처

- Microsoft Learn: [RtlMoveVolatileMemory](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlmovevolatilememory)
