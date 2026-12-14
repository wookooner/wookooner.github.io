---
title: "RTL_HEAP_PARAMETERS"
ko: "힙 매개변수"
kind: struct
summary: "RTL_HEAP_PARAMETERS 구조체에 대한 설명이다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Run-Time Library]]"
related: ["[[RTL_HEAP_COMMIT_ROUTINE]]", "[[RtlCreateHeap]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-rtl_heap_parameters"
---

## 공식 설명

> Learn more about the RTL_HEAP_PARAMETERS structure.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| 최소 지원 | Windows XP |

## 필드

- [[RTL_HEAP_PARAMETERS.Length|Length]] — 구조체 크기
- [[RTL_HEAP_PARAMETERS.SegmentReserve|SegmentReserve]] — 세그먼트 예약 크기
- [[RTL_HEAP_PARAMETERS.SegmentCommit|SegmentCommit]] — 세그먼트 커밋 크기
- [[RTL_HEAP_PARAMETERS.DeCommitFreeBlockThreshold|DeCommitFreeBlockThreshold]] — 디커밋 빈 블록 임계값
- [[RTL_HEAP_PARAMETERS.DeCommitTotalFreeThreshold|DeCommitTotalFreeThreshold]] — 디커밋 전체 빈 공간 임계값
- [[RTL_HEAP_PARAMETERS.MaximumAllocationSize|MaximumAllocationSize]] — 최대 할당 크기
- [[RTL_HEAP_PARAMETERS.VirtualMemoryThreshold|VirtualMemoryThreshold]] — 가상 메모리 임계값
- [[RTL_HEAP_PARAMETERS.InitialCommit|InitialCommit]] — 초기 커밋 크기
- [[RTL_HEAP_PARAMETERS.InitialReserve|InitialReserve]] — 초기 예약 크기
- [[RTL_HEAP_PARAMETERS.CommitRoutine|CommitRoutine]] — 커밋 루틴 포인터
- [[RTL_HEAP_PARAMETERS.Reserved|Reserved]] — 시스템 예약

## 출처

- Microsoft Learn: [RTL_HEAP_PARAMETERS](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-rtl_heap_parameters)
