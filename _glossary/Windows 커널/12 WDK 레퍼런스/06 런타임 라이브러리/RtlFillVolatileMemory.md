---
title: "RtlFillVolatileMemory"
ko: "설정 보장 메모리 채우기"
kind: function
summary: "설정 작업이 반드시 수행되어야 하는 상황에서 RtlFillMemory와 같은 동작을 제공한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Run-Time Library]]"
related: ["[[RtlFillMemory]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfillvolatilememory"
---

## 공식 설명

> Provides RtlFillMemory behavior in situations where the developer needs to be sure that the setting operation occurs.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 라이브러리 | volatileaccessk.lib (Kernel mode), volatileaccessu.lib (User mode) |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Destination` | out | A pointer to the starting address of the block of memory to fill. |  |
| `Length` | in | The size of the block of memory to fill, in bytes. |  |
| `Fill` | in | The byte value with which to fill the memory block. |  |

## 반환값

Returns the value of *Destination*.

## 출처

- Microsoft Learn: [RtlFillVolatileMemory](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfillvolatilememory)
