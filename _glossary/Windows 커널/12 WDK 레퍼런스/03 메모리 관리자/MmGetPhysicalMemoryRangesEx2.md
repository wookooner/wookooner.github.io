---
title: "MmGetPhysicalMemoryRangesEx2"
ko: "물리 메모리 범위 조회"
kind: function
summary: "MmGetPhysicalMemoryRangesEx2 루틴은 시스템의 물리 메모리 범위를 담고 있는 비페이지 풀 블록의 가상 주소를 반환한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmgetphysicalmemoryrangesex2"
---

## 공식 설명

> The MmGetPhysicalMemoryRangesEx2 routine returns the virtual address of a nonpaged pool block which contains the physical memory ranges in the system.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 최소 지원 | Windows 10, version 2004 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `PartitionObject` |  |  |  |
| `Flags` |  |  |  |

## 반환값

NULL on failure.

## 출처

- Microsoft Learn: [MmGetPhysicalMemoryRangesEx2](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmgetphysicalmemoryrangesex2)
