---
title: "IoVerifyVolume"
ko: "볼륨 검증"
kind: function
summary: "IoVerifyVolume 함수에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
related: ["[[IoGetDeviceToVerify]]", "[[IoSetDeviceToVerify]]", "[[DEVICE_OBJECT]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioverifyvolume"
---

## 공식 설명

> Learn more about the IoVerifyVolume function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | Pointer to a DEVICE_OBJECT structure that identifies the device object for the device on which the volume is to be verified/mounted. | [[DEVICE_OBJECT]] |
| `AllowRawMount` | in | A value of TRUE indicates that this verify request is being issued on behalf of a DASD (direct-access storage device) open request, which indicates that a raw mount should be performed if the verify request fails. |  |

## 반환값

IoVerifyVolume returns the NTSTATUS code from the verify operation, which might be one of the following values: | Return code | Description | | ----------- | ----------- | | STATUS_SUCCESS | IoVerifyVolume determined that the volume has not changed or was not previously mounted. | |…

## 출처

- Microsoft Learn: [IoVerifyVolume](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioverifyvolume)
