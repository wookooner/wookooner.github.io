---
title: "IoAttachDeviceToDeviceStackSafe"
ko: "장치 스택에 장치 연결"
kind: function
summary: "IoAttachDeviceToDeviceStackSafe 루틴은 호출자의 장치 객체를 드라이버 스택의 최상위 장치 객체에 연결한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioattachdevicetodevicestacksafe"
---

## 공식 설명

> The IoAttachDeviceToDeviceStackSafe routine attaches the caller's device object to the topmost device object in a driver stack.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | This routine is available on Update Rollup for Windows 2000 Service Pack 4 (SP4) and on Windows XP and later. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SourceDevice` | in | Pointer to a caller-created device object. |  |
| `TargetDevice` | in | Pointer to the device object in the stack to which the SourceDevice object is to be attached. |  |
| `AttachedToDeviceObject` | out | On input, this parameter specifies the address of SourceDevice->DeviceExtension->AttachedToDeviceObject, which must contain a NULL pointer. |  |

## 반환값

IoAttachDeviceToDeviceStackSafe returns STATUS_SUCCESS if SourceDevice is successfully attached above the TargetDevice; otherwise it returns STATUS_NO_SUCH_DEVICE.

## 출처

- Microsoft Learn: [IoAttachDeviceToDeviceStackSafe](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioattachdevicetodevicestacksafe)
