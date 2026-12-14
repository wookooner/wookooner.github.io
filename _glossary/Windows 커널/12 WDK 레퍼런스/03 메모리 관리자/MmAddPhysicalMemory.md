---
title: "MmAddPhysicalMemory"
ko: "물리 메모리 범위 추가"
kind: function
summary: "MmAddPhysicalMemory 함수는 시스템에 물리 메모리 범위를 추가한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-wdm-mmaddphysicalmemory"
---

## 공식 설명

> The MmAddPhysicalMemory function adds a range of physical memory to the system.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= APC_LEVEL |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `StartAddress` | in | Supplies the starting physical address of the range to be added. |  |
| `NumberOfBytes` | in | Supplies the size, in bytes, of the memory range to be added. |  |

## 반환값

Returns an NTSTATUS code.

## 출처

- Microsoft Learn: [MmAddPhysicalMemory](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-wdm-mmaddphysicalmemory)
