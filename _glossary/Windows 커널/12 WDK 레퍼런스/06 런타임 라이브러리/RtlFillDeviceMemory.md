---
title: "RtlFillDeviceMemory"
ko: "장치 메모리 채우기"
kind: function
summary: "RtlFillDeviceMemory 루틴은 장치 메모리 블록을 지정한 채움 값으로 채우고 채워진 메모리에 대한 포인터를 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
related: ["[[RtlFillMemory]]", "[[RtlSetVolatileMemory]]", "[[RtlCompareDeviceMemory]]", "[[RtlEqualDeviceMemory]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfilldevicememory"
---

## 공식 설명

> The RtlFillDeviceMemory routine fills a block of device memory with the specified fill value and returns a pointer to the filled memory.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level (see Remarks section) |
| 라이브러리 | volatileaccessk.lib (Kernel mode), volatileaccessu.lib (User mode) · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Destination` | out | A pointer to the starting address of the volatile device memory block to fill. |  |
| `Length` | in | The size of the block of memory to fill, in bytes. |  |
| `Fill` | in | The byte value with which to fill the memory block. |  |

## 반환값

RtlFillDeviceMemory returns a pointer to the filled volatile device memory block (Destination).

## 출처

- Microsoft Learn: [RtlFillDeviceMemory](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfilldevicememory)
