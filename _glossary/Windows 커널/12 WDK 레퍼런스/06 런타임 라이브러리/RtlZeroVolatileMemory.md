---
title: "RtlZeroVolatileMemory"
ko: "volatile 메모리 0 채우기"
kind: function
summary: "RtlFillVolatileMemory를 감싸는 편의 래퍼를 제공한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Run-Time Library]]"
related: ["[[RtlFillVolatileMemory]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlzerovolatilememory"
---

## 공식 설명

> Provides a convenience wrapper around RtlFillVolatileMemory.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 라이브러리 | volatileaccessk.lib (Kernel mode), volatileaccessu.lib (User mode) |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Destination` | out | A pointer to the starting address of the block of memory to fill with zeros. |  |
| `Length` | in | The size of the block of memory to fill with zeros, in bytes. |  |

## 반환값

Returns the value of *Destination*.

## 출처

- Microsoft Learn: [RtlZeroVolatileMemory](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlzerovolatilememory)
