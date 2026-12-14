---
title: "MEMORY_INFORMATION_CLASS"
ko: "메모리 정보 클래스"
kind: type
summary: "ZwQueryVirtualMemory 함수로 가져올 수 있는 메모리 정보의 클래스를 정의한다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Memory Manager]]"
related: ["[[ZwQueryVirtualMemory]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ne-ntifs-_memory_information_class"
---

## 공식 설명

> Defines classes of memory information that can be retrieved by using the ZwQueryVirtualMemory function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| 최소 지원 | Windows 10 |

## 값

- [[MEMORY_INFORMATION_CLASS.MemoryBasicInformation|MemoryBasicInformation]] — 기본 메모리 정보

## 출처

- Microsoft Learn: [MEMORY_INFORMATION_CLASS](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ne-ntifs-_memory_information_class)
