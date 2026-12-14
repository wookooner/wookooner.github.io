---
title: "IoSetPartitionInformationEx"
ko: "파티션 정보 설정(확장)"
kind: function
summary: "DeviceObject가 나타내는 디스크에 대해, IoSetPartitionInformationEx 루틴은 SET_PARTITION_INFORMATION_EX 구조체에 지정된 정보로 파티션 테이블 항목을 초기화한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iosetpartitioninformationex"
---

## 공식 설명

> For the disk represented by DeviceObject, the IoSetPartitionInformationEx routine initializes a partition table entry with the information specified in the SET_PARTITION_INFORMATION_EX structure.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | Pointer to the device object representing the device on which the partition type is to be set. |  |
| `PartitionNumber` | in | Specifies the partition number on the device whose partition type is to be set. |  |
| `PartitionInfo` | in | A structure whose PartitionType member specifies the type for the partition. |  |

## 반환값

If IoSetPartitionInformationEx returns STATUS_SUCCESS, the disk driver updates its notion of the partition type for this partition in its device extension.

## 출처

- Microsoft Learn: [IoSetPartitionInformationEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iosetpartitioninformationex)
