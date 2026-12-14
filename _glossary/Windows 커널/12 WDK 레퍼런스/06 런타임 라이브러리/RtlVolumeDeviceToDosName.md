---
title: "RtlVolumeDeviceToDosName"
ko: "볼륨 장치의 MS-DOS 경로 반환"
kind: function
summary: "RtlVolumeDeviceToDosName 루틴은 Windows XP 이후 버전에서 더 이상 사용되지 않으며 IoVolumeDeviceToDosName을 대신 사용해야 한다. 이 루틴은 파일 시스템 볼륨을 나타내는 지정한 장치 객체의 MS-DOS 경로를 반환한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlvolumedevicetodosname"
---

## 공식 설명

> The RtlVolumeDeviceToDosName routine is obsolete for Windows XP and later versions of Windows. Use IoVolumeDeviceToDosName instead.RtlVolumeDeviceToDosName returns the MS-DOS path for a specified device object that represents a file system volume.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Obsolete for Microsoft Windows XP and later versions of Windows. Use IoVolumeDeviceToDosName instead. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `VolumeDeviceObject` | in | Pointer to a device object that represents a volume device object created by a storage class driver. |  |
| `DosName` | out | Pointer to a Unicode string containing the MS-DOS path of the volume device object specified by VolumeDeviceObject. |  |

## 반환값

RtlVolumeDeviceToDosName returns STATUS_SUCCESS or an appropriate error status.

## 출처

- Microsoft Learn: [RtlVolumeDeviceToDosName](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlvolumedevicetodosname)
