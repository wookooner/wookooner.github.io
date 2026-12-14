---
title: "IoEnumerateDeviceObjectList"
ko: "장치 객체 목록 열거"
kind: function
summary: "IoEnumerateDeviceObjectList 루틴에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
related: ["[[ExAllocatePool2]]", "[[ExAllocatePool3]]", "[[IoGetAttachedDevice]]", "[[IoGetAttachedDeviceReference]]", "[[IoGetLowerDeviceObject]]", "[[ObDereferenceObject]]", "[[ZwUnloadDriver]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioenumeratedeviceobjectlist"
---

## 공식 설명

> Learn more about the IoEnumerateDeviceObjectList routine.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 SP4 Update Rollup; Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DriverObject` | in | A pointer to the driver object for the driver. |  |
| `DeviceObjectList` | out | A pointer to a caller-allocated array that receives the device object pointers. |  |
| `DeviceObjectListSize` | in | Size, in bytes, of the DeviceObjectList array. |  |
| `ActualNumberDeviceObjects` | out | Actual number of device objects found in the driver object's device object list. |  |

## 반환값

IoEnumerateDeviceObjectList returns an NTSTATUS code such as one of the following values: | Return code | Description | | ----------- | ----------- | | STATUS_SUCCESS | The call to IoEnumerateDeviceObjectList completed successfully. | | STATUS_BUFFER_TOO_SMALL | The array at DeviceObjectList is…

## 출처

- Microsoft Learn: [IoEnumerateDeviceObjectList](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioenumeratedeviceobjectlist)
