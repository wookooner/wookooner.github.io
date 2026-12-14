---
title: "IoAttachDevice"
ko: "장치 객체를 대상에 연결"
kind: function
summary: "IoAttachDevice 루틴은 호출자의 장치 객체를 이름이 지정된 대상 장치 객체에 연결하여 대상 장치로 향하는 I/O 요청이 먼저 호출자에게 전달되도록 한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[DEVICE_OBJECT]]", "[[IoAttachDeviceToDeviceStack]]", "[[IoAttachDeviceToDeviceStackSafe]]", "[[IoCreateDevice]]", "[[IoDetachDevice]]", "[[IoGetRelatedDeviceObject]]", "[[DRIVER_DISPATCH]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioattachdevice"
---

## 공식 설명

> The IoAttachDevice routine attaches the caller's device object to a named target device object, so that I/O requests bound for the target device are routed first to the caller.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SourceDevice` | in | Pointer to the caller-created device object. |  |
| `TargetDevice` | in | Pointer to a buffer containing the name of the device object to which the specified *SourceDevice* is to be attached. |  |
| `AttachedDevice` | out | Pointer to caller-allocated storage for a pointer. |  |

## 반환값

IoAttachDevice can return one of the following NTSTATUS values:

## 출처

- Microsoft Learn: [IoAttachDevice](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioattachdevice)
