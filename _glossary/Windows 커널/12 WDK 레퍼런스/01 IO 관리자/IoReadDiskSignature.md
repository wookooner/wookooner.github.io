---
title: "IoReadDiskSignature"
ko: "디스크 서명 읽기"
kind: function
summary: "IoReadDiskSignature 루틴은 디스크의 파티션 테이블에 대한 디스크 서명 정보를 읽는다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioreaddisksignature"
---

## 공식 설명

> The IoReadDiskSignature routine reads the disk signature information for the partition table of a disk.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | This routine is only available on Windows XP and later. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | Specifies the device object for the disk to read. |  |
| `BytesPerSector` | in | Specifies the number of bytes per sector of the disk. |  |
| `Signature` | out | Pointer to a DISK_SIGNATURE structure the routine uses to return the disk signature information. |  |

## 반환값

The routine returns STATUS_SUCCESS on success, or the appropriate error code on failure.

## 출처

- Microsoft Learn: [IoReadDiskSignature](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioreaddisksignature)
