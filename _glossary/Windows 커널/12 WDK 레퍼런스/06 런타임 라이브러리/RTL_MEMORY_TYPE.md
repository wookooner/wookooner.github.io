---
title: "RTL_MEMORY_TYPE"
ko: "힙 메모리 유형"
kind: type
summary: "힙이 사용해야 하는 메모리 유형을 정의한다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Run-Time Library]]"
related: ["[[RTL_SEGMENT_HEAP_MEMORY_SOURCE]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ne-ntifs-_rtl_memory_type"
---

## 공식 설명

> Defines the memory type the heap is supposed to use.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |

## 값

- [[RTL_MEMORY_TYPE.MemoryTypePaged|MemoryTypePaged]] — 페이지 메모리 형식
- [[RTL_MEMORY_TYPE.MemoryTypeNonPaged|MemoryTypeNonPaged]] — 비페이지 메모리 형식
- [[RTL_MEMORY_TYPE.MemoryType64KPage|MemoryType64KPage]] — 64K 페이지 형식
- [[RTL_MEMORY_TYPE.MemoryTypeLargePage|MemoryTypeLargePage]] — 대형 페이지 형식
- [[RTL_MEMORY_TYPE.MemoryTypeHugePage|MemoryTypeHugePage]] — 초대형 페이지 형식
- [[RTL_MEMORY_TYPE.MemoryTypeCustom|MemoryTypeCustom]] — 사용자 지정 메모리 형식
- [[RTL_MEMORY_TYPE.MemoryTypeMax|MemoryTypeMax]] — 열거형 최댓값

## 출처

- Microsoft Learn: [RTL_MEMORY_TYPE](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ne-ntifs-_rtl_memory_type)
