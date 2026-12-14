---
title: "IoSetSystemPartition"
ko: "시스템 파티션 설정"
kind: function
summary: "IoSetSystemPartition 루틴은 시스템의 부팅 파티션을 설정한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iosetsystempartition"
---

## 공식 설명

> The IoSetSystemPartition routine sets the boot partition for the system.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows XP and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `VolumeNameString` | in | Pointer to a Unicode string that specifies the MS-DOS name of the system partition. |  |

## 반환값

STATUS_SUCCESS if the boot partition can be set, or an error code on failure.

## 출처

- Microsoft Learn: [IoSetSystemPartition](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iosetsystempartition)
