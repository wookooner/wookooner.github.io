---
title: "IoSetStartIoAttributes"
ko: "StartIo 특성 설정"
kind: function
summary: "wdm.h의 IoSetStartIoAttributes 루틴은 드라이버의 StartIo 루틴에 대한 특성을 설정한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iosetstartioattributes"
---

## 공식 설명

> The IoSetStartIoAttributes routine in wdm.h sets attributes for the driver's StartIo routine.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available for Microsoft Windows XP and later versions of the Windows operating system. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | Pointer to the device object for the driver's device. |  |
| `DeferredStartIo` | in | If TRUE, the I/O manager will defer any call to the driver's StartIo routine while the driver is already inside the routine. |  |
| `NonCancelable` | in | If TRUE, the IRP cannot be canceled once it has been dequeued by a call to IoStartNextPacket. |  |

## 출처

- Microsoft Learn: [IoSetStartIoAttributes](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iosetstartioattributes)
