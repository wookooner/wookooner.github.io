---
title: "IoVerifyPartitionTable"
ko: "파티션 테이블 유효성 검사"
kind: function
summary: "IoVerifyPartitionTable 루틴은 디스크의 파티션 테이블이 유효한지 확인한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioverifypartitiontable"
---

## 공식 설명

> The IoVerifyPartitionTable routine checks the validity of the partition table for a disk.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows XP. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | Specifies the device object of the disk to verify. |  |
| `FixErrors` | in | Specifies if the routine should correct any correctable errors in the partition table. |  |

## 반환값

The routine returns STATUS_SUCCESS if the partition table is error-free.

## 출처

- Microsoft Learn: [IoVerifyPartitionTable](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioverifypartitiontable)
