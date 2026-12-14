---
title: "RTL_SEGMENT_HEAP_VA_CALLBACKS"
ko: "세그먼트 힙 VA 콜백"
kind: struct
summary: "RTL_SEGMENT_HEAP_VA_CALLBACKS 구조체에 대한 설명이다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-rtl_segment_heap_va_callbacks"
---

## 공식 설명

> Learn more about the RTL_SEGMENT_HEAP_VA_CALLBACKS structure.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| 최소 지원 | Windows 11, version 22H2 |

## 필드

- [[RTL_SEGMENT_HEAP_VA_CALLBACKS.CallbackContext|CallbackContext]] — 시스템 예약
- [[RTL_SEGMENT_HEAP_VA_CALLBACKS.AllocateVirtualMemory|AllocateVirtualMemory]] — 시스템 예약
- [[RTL_SEGMENT_HEAP_VA_CALLBACKS.FreeVirtualMemory|FreeVirtualMemory]] — 시스템 예약
- [[RTL_SEGMENT_HEAP_VA_CALLBACKS.QueryVirtualMemory|QueryVirtualMemory]] — 시스템 예약

## 출처

- Microsoft Learn: [RTL_SEGMENT_HEAP_VA_CALLBACKS](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-rtl_segment_heap_va_callbacks)
