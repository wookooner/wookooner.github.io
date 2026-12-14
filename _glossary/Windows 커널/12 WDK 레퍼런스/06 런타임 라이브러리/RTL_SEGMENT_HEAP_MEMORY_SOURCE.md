---
title: "RTL_SEGMENT_HEAP_MEMORY_SOURCE"
ko: "세그먼트 힙 메모리 소스"
kind: struct
summary: "RTL_SEGMENT_HEAP_MEMORY_SOURCE 구조체는 세그먼트 힙 메모리 소스를 지정한다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_rtl_segment_heap_memory_source"
---

## 공식 설명

> The RTL_SEGMENT_HEAP_MEMORY_SOURCE structure specifies the segment heap memory source.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |

## 필드

- [[RTL_SEGMENT_HEAP_MEMORY_SOURCE.Flags|Flags]] — 세그먼트 힙 플래그
- [[RTL_SEGMENT_HEAP_MEMORY_SOURCE.MemoryTypeMask|MemoryTypeMask]] — 메모리 형식 마스크
- [[RTL_SEGMENT_HEAP_MEMORY_SOURCE.NumaNode|NumaNode]] — NUMA 노드 번호
- [[RTL_SEGMENT_HEAP_MEMORY_SOURCE.PartitionHandle|PartitionHandle]] — 파티션 핸들
- [[RTL_SEGMENT_HEAP_MEMORY_SOURCE.Callbacks|Callbacks]] — VA 콜백 포인터
- [[RTL_SEGMENT_HEAP_MEMORY_SOURCE.Reserved|Reserved]] — 예약됨

## 출처

- Microsoft Learn: [RTL_SEGMENT_HEAP_MEMORY_SOURCE](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_rtl_segment_heap_memory_source)
