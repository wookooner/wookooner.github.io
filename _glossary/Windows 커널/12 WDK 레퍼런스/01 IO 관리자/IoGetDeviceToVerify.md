---
title: "IoGetDeviceToVerify"
ko: "검증할 장치 가져오기"
kind: function
summary: "IoGetDeviceToVerify 함수에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
related: ["[[IoIsErrorUserInduced]]", "[[IoSetDeviceToVerify]]", "[[IoSetHardErrorOrVerifyDevice]]", "[[PsGetCurrentThread]]", "[[_ETHREAD]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iogetdevicetoverify"
---

## 공식 설명

> Learn more about the IoGetDeviceToVerify function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Thread` | in | Pointer to an ETHREAD structure whose device object is being queried. | [[_ETHREAD]] |

## 반환값

IoGetDeviceToVerify returns a pointer to a DEVICE_OBJECT structure that identifies the device object representing a device on which the media should be verified.

## 출처

- Microsoft Learn: [IoGetDeviceToVerify](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iogetdevicetoverify)
