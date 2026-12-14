---
title: "IoWritePartitionTable"
ko: "파티션 테이블 쓰기(사용 중단)"
kind: function
summary: "IoWritePartitionTable 루틴은 더 이상 사용되지 않으며 기존 드라이버를 지원하기 위해서만 제공된다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iowritepartitiontable"
---

## 공식 설명

> The IoWritePartitionTable routine is obsolete and is provided only to support existing drivers.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | Pointer to the device object representing the disk whose partition tables are to be written. |  |
| `SectorSize` | in | Specifies the size in bytes of sectors on the device. |  |
| `SectorsPerTrack` | in | Specifies the track size on the device. |  |
| `NumberOfHeads` | in | Specifies the number of tracks per cylinder. |  |
| `PartitionBuffer` | in | Pointer to the drive layout buffer that contains the partition list entries. |  |

## 반환값

IoWritePartitionTablo returns a status code of STATUS_SUCCESS if all writes were completed without error.

## 출처

- Microsoft Learn: [IoWritePartitionTable](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iowritepartitiontable)
