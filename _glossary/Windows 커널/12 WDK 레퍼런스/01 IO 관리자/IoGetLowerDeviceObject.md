---
title: "IoGetLowerDeviceObject"
ko: "하위 장치 객체 가져오기"
kind: function
summary: "IoGetLowerDeviceObject 함수에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
related: ["[[IoGetAttachedDevice]]", "[[IoGetAttachedDeviceReference]]", "[[ObDereferenceObject]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iogetlowerdeviceobject"
---

## 공식 설명

> Learn more about the IoGetLowerDeviceObject function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 SP4 Update Rollup; Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | A pointer to the device object in the stack for which the next-lower-level device object is to be returned. |  |

## 반환값

IoGetLowerDeviceObject returns a pointer to the next-lower-level device object on the driver stack.

## 출처

- Microsoft Learn: [IoGetLowerDeviceObject](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iogetlowerdeviceobject)
