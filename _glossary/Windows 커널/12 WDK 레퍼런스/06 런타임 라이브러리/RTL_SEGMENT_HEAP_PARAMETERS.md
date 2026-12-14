---
title: "RTL_SEGMENT_HEAP_PARAMETERS"
ko: "세그먼트 힙 매개변수"
kind: struct
summary: "RTL_SEGMENT_HEAP_PARAMETERS 구조체는 세그먼트 힙 매개변수를 담는다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_rtl_segment_heap_parameters"
---

## 공식 설명

> The RTL_SEGMENT_HEAP_PARAMETERS structure contains the segment heap parameters.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |

## 필드

- [[RTL_SEGMENT_HEAP_PARAMETERS.Version|Version]] — 구조체 크기
- [[RTL_SEGMENT_HEAP_PARAMETERS.Size|Size]] — 반환 데이터 크기
- [[RTL_SEGMENT_HEAP_PARAMETERS.Flags|Flags]] — 세그먼트 힙 플래그
- [[RTL_SEGMENT_HEAP_PARAMETERS.MemorySource|MemorySource]] — 세그먼트 힙 메모리 원본
- [[RTL_SEGMENT_HEAP_PARAMETERS.Reserved|Reserved]] — 예약됨

## 출처

- Microsoft Learn: [RTL_SEGMENT_HEAP_PARAMETERS](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_rtl_segment_heap_parameters)
