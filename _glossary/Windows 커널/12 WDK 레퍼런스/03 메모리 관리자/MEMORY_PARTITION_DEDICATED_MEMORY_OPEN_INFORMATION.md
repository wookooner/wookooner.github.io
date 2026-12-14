---
title: "MEMORY_PARTITION_DEDICATED_MEMORY_OPEN_INFORMATION"
ko: "전용 메모리 열기 정보"
kind: struct
summary: "MEMORY_PARTITION_DEDICATED_MEMORY_OPEN_INFORMATION 구조체를 정의한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-memory_partition_dedicated_memory_open_information"
---

## 공식 설명

> Defines the MEMORY_PARTITION_DEDICATED_MEMORY_OPEN_INFORMATION structure.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 필드

- [[MEMORY_PARTITION_DEDICATED_MEMORY_OPEN_INFORMATION.DedicatedMemoryTypeId|DedicatedMemoryTypeId]]
- [[MEMORY_PARTITION_DEDICATED_MEMORY_OPEN_INFORMATION.HandleAttributes|HandleAttributes]] — 핸들 특성
- [[MEMORY_PARTITION_DEDICATED_MEMORY_OPEN_INFORMATION.DesiredAccess|DesiredAccess]] — 요청 액세스
- [[MEMORY_PARTITION_DEDICATED_MEMORY_OPEN_INFORMATION.DedicatedMemoryPartitionHandle|DedicatedMemoryPartitionHandle]]

## 출처

- Microsoft Learn: [MEMORY_PARTITION_DEDICATED_MEMORY_OPEN_INFORMATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-memory_partition_dedicated_memory_open_information)
