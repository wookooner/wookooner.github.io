---
title: "IoSetDeviceToVerify"
ko: "검증할 장치 설정"
kind: function
summary: "IoSetDeviceToVerify 루틴에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
related: ["[[IRP]]", "[[IoGetDeviceToVerify]]", "[[IoVerifyVolume]]", "[[PsGetCurrentThread]]", "[[_ETHREAD]]", "[[DEVICE_OBJECT]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iosetdevicetoverify"
---

## 공식 설명

> Learn more about the IoSetDeviceToVerify routine.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Thread` | in | Pointer to an ETHREAD thread object structure for the thread. | [[_ETHREAD]] |
| `DeviceObject` | in, optional | Pointer to a DEVICE_OBJECT structure that identifies the device object for a removable-media device. | [[DEVICE_OBJECT]] |

## 출처

- Microsoft Learn: [IoSetDeviceToVerify](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iosetdevicetoverify)
