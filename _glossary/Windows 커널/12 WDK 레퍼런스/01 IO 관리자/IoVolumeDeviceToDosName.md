---
title: "IoVolumeDeviceToDosName"
ko: "볼륨 장치의 MS-DOS 경로 조회"
kind: function
summary: "IoVolumeDeviceToDosName 루틴은 파일 시스템 볼륨을 나타내는 지정한 장치 객체의 MS-DOS 경로를 반환한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
related: ["[[UNICODE_STRING]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iovolumedevicetodosname"
---

## 공식 설명

> The IoVolumeDeviceToDosName routine returns the MS-DOS path for a specified device object that represents a file system volume.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `VolumeDeviceObject` | in | A pointer to a device object that represents a volume device object created by a storage class driver. |  |
| `DosName` | out | A pointer to a caller-allocated UNICODE_STRING structure. | [[UNICODE_STRING]] |

## 반환값

IoVolumeDeviceToDosName returns STATUS_SUCCESS if the call is successful.

## 출처

- Microsoft Learn: [IoVolumeDeviceToDosName](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iovolumedevicetodosname)
