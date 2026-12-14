---
title: "IoSetPartitionInformation"
ko: "파티션 정보 설정(사용 중단)"
kind: function
summary: "IoSetPartitionInformation 루틴은 더 이상 사용되지 않으며 기존 드라이버를 지원하기 위해서만 제공된다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iosetpartitioninformation"
---

## 공식 설명

> The IoSetPartitionInformation routine is obsolete and is provided only to support existing drivers.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | Pointer to the device object representing the device on which the partition type is to be set. |  |
| `SectorSize` | in | Specifies the size, in bytes, of sectors on the disk. |  |
| `PartitionNumber` | in | Specifies the partition number on the device whose partition type is to be set. |  |
| `PartitionType` | in | Specifies the type for the partition. |  |

## 반환값

If IoSetPartitionInformation returns STATUS_SUCCESS, the disk driver updates its notion of the partition type for this partition in its device extension.

## 출처

- Microsoft Learn: [IoSetPartitionInformation](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iosetpartitioninformation)
