---
title: "PHYSICAL_COUNTER_RESOURCE_LIST"
ko: "물리 카운터 리소스 목록"
kind: struct
summary: "PHYSICAL_COUNTER_RESOURCE_LIST 구조체는 PHYSICAL_COUNTER_RESOURCE_DESCRIPTOR 구조체의 배열을 설명한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Memory Manager]]"
related: ["[[PHYSICAL_COUNTER_RESOURCE_DESCRIPTOR]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_physical_counter_resource_list"
---

## 공식 설명

> The PHYSICAL_COUNTER_RESOURCE_LIST structure describes an array of PHYSICAL_COUNTER_RESOURCE_DESCRIPTOR structures.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 최소 지원 | Supported in Windows 7 and later versions of Windows. |

## 필드

- [[PHYSICAL_COUNTER_RESOURCE_LIST.Count|Count]] — 요소 수
- [[PHYSICAL_COUNTER_RESOURCE_LIST.Descriptors|Descriptors]] — 디스크립터 배열

## 출처

- Microsoft Learn: [PHYSICAL_COUNTER_RESOURCE_LIST](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_physical_counter_resource_list)
