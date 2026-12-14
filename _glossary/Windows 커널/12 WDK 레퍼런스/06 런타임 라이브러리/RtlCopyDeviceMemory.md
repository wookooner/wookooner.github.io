---
title: "RtlCopyDeviceMemory"
ko: "장치 메모리 복사"
kind: function
summary: "RtlCopyVolatileMemory와 같은 동작을 제공하되, 장치 메모리에 접근할 때 정렬 폴트가 발생하지 않도록 추가로 보장해야 하는 상황에서 사용한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Run-Time Library]]"
related: ["[[RtlCopyMemory]]", "[[RtlCopyVolatileMemory]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlcopydevicememory"
---

## 공식 설명

> Provides RtlCopyVolatileMemory behavior in situations where the developer needs to additionally be sure that alignment faults won't be generated when accessing device memory.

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

- Microsoft Learn: [RtlCopyDeviceMemory](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlcopydevicememory)
