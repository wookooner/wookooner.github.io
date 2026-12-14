---
title: "RtlSetVolatileMemory"
ko: "volatile 메모리 채우기"
kind: function
summary: "설정 작업이 반드시 수행되어야 하고 채워진 메모리에 대한 포인터를 반환해야 하는 상황에서 RtlFillMemory 동작을 제공한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Run-Time Library]]"
related: ["[[RtlFillMemory]]", "[[RtlFillVolatileMemory]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlsetvolatilememory"
---

## 공식 설명

> Provides RtlFillMemory behavior in situations where the developer needs to be sure that the setting operation occurs and returns a pointer to the filled memory.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 라이브러리 | volatileaccessk.lib (Kernel mode), volatileaccessu.lib (User mode) |
| 최소 지원 | See Remarks |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Destination` | out | A pointer to the starting address of the block of memory to fill. |  |
| `Fill` | in | The byte value with which to fill the memory block. |  |
| `Length` | in | The size of the block of memory to fill, in bytes. |  |

## 반환값

Returns a pointer to the filled memory block (*Destination*).

## 출처

- Microsoft Learn: [RtlSetVolatileMemory](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlsetvolatilememory)
