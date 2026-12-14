---
title: "IoCreateDisk"
ko: "디스크 초기화"
kind: function
summary: "IoCreateDisk 루틴은 새 파티션 테이블을 만들어 원시 디스크를 초기화한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iocreatedisk"
---

## 공식 설명

> The IoCreateDisk routine initializes a raw disk by creating a new partition table.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | This routine is only available on Windows XP and later. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | Specifies the DEVICE_OBJECT for the raw disk. |  |
| `Disk` | in, optional | Pointer to a CREATE_DISK structure that specifies the type and parameters for the partition table. |  |

## 반환값

Returns STATUS_SUCCESS on success, or the appropriate error code on failure.

## 출처

- Microsoft Learn: [IoCreateDisk](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iocreatedisk)
