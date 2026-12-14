---
title: "MEMORY_BASIC_INFORMATION"
ko: "메모리 기본 정보"
kind: struct
aliases: ["MEM_FREE", "MEM_IMAGE", "MEM_MAPPED", "MEM_PRIVATE", "PAGE_EXECUTE", "PAGE_GUARD", "PAGE_NOCACHE", "PAGE_WRITECOMBINE"]
summary: "프로세스의 가상 주소 공간 내 페이지 범위에 대한 정보를 담는다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Memory Manager]]"
related: ["[[ZwQueryVirtualMemory]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_memory_basic_information"
---

## 공식 설명

> Contains information about a range of pages in the virtual address space of a process.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| 최소 지원 | Windows 10 |

## 필드

- [[MEMORY_BASIC_INFORMATION.BaseAddress|BaseAddress]] — 페이지 영역 기준 주소
- [[MEMORY_BASIC_INFORMATION.AllocationBase|AllocationBase]] — 할당 기준 주소
- [[MEMORY_BASIC_INFORMATION.AllocationProtect|AllocationProtect]] — 초기 할당 보호 옵션
- [[MEMORY_BASIC_INFORMATION.PartitionId|PartitionId]] — 시스템 예약
- [[MEMORY_BASIC_INFORMATION.RegionSize|RegionSize]] — 영역 크기
- [[MEMORY_BASIC_INFORMATION.State|State]] — 페이지 상태
- [[MEMORY_BASIC_INFORMATION.Protect|Protect]] — 페이지 액세스 보호
- [[MEMORY_BASIC_INFORMATION.Type|Type]] — 페이지 형식

## 출처

- Microsoft Learn: [MEMORY_BASIC_INFORMATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_memory_basic_information)
