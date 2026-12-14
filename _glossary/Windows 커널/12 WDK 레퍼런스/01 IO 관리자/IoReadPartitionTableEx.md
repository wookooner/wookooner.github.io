---
title: "IoReadPartitionTableEx"
ko: "파티션 테이블 읽기(확장)"
kind: function
summary: "IoReadPartitionTableEx 루틴은 지정한 섹터 크기를 가진 디스크의 파티션 목록을 읽고 인식된 각 파티션에 대해 파티션 목록에 항목을 만든다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioreadpartitiontableex"
---

## 공식 설명

> The IoReadPartitionTableEx routine reads a list of partitions on a disk having a specified sector size and creates an entry in the partition list for each recognized partition.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | Pointer to the device object for the disk whose partitions are to be read. |  |
| `DriveLayout` |  |  |  |

## 반환값

This routine returns a value of STATUS_SUCCESS if at least one sector table was read.

## 출처

- Microsoft Learn: [IoReadPartitionTableEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioreadpartitiontableex)
