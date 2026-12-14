---
title: "IO_PRIORITY_INFO"
ko: "I/O 우선순위 정보"
kind: struct
summary: "IO_PRIORITY_INFO 구조체는 스레드 우선순위 정보를 담는 데 사용된다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_io_priority_info"
---

## 공식 설명

> The IO_PRIORITY_INFO structure is used to hold thread priority information.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| 최소 지원 | This structure is available starting with Windows Vista. |

## 필드

- [[IO_PRIORITY_INFO.Size|Size]] — 구조체 크기
- [[IO_PRIORITY_INFO.ThreadPriority|ThreadPriority]] — 스레드 우선순위
- [[IO_PRIORITY_INFO.PagePriority|PagePriority]] — 페이징 우선순위
- [[IO_PRIORITY_INFO.IoPriority|IoPriority]] — I/O 우선순위

## 출처

- Microsoft Learn: [IO_PRIORITY_INFO](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_io_priority_info)
