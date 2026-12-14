---
title: "IoReadPartitionTable"
ko: "파티션 테이블 읽기(사용 중단)"
kind: function
summary: "IoReadPartitionTable 루틴은 더 이상 사용되지 않으며 기존 드라이버를 지원하기 위해서만 제공된다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioreadpartitiontable"
---

## 공식 설명

> The IoReadPartitionTable routine is obsolete and is provided only to support existing drivers.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | Pointer to the device object for the disk whose partitions are to be read. |  |
| `SectorSize` | in | Specifies the size of the sectors on the disk. |  |
| `ReturnRecognizedPartitions` | in | Indicates whether only recognized partitions or all partition entries should be returned. |  |
| `PartitionBuffer` | out | Pointer to an uninitialized address. |  |

## 반환값

This routine returns a value of STATUS_SUCCESS if at least one sector table was read.

## 출처

- Microsoft Learn: [IoReadPartitionTable](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioreadpartitiontable)
