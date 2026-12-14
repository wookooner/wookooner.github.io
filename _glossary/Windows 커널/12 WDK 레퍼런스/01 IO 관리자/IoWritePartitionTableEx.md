---
title: "IoWritePartitionTableEx"
ko: "파티션 테이블 쓰기(확장)"
kind: function
summary: "IoWritePartitionTableEx 루틴은 주어진 장치 객체가 나타내는 디스크의 각 파티션에 대해 파티션 목록 버퍼의 항목으로 파티션 테이블을 쓴다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iowritepartitiontableex"
---

## 공식 설명

> The IoWritePartitionTableEx routine writes partition tables from the entries in the partition list buffer for each partition on the disk represented by the given device object.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | Pointer to the device object representing the disk whose partition tables are to be written. |  |
| `DriveLayout` |  |  |  |

## 반환값

IoWritePartitionTableEx returns a status code of STATUS_SUCCESS if all writes were completed without error.

## 출처

- Microsoft Learn: [IoWritePartitionTableEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iowritepartitiontableex)
