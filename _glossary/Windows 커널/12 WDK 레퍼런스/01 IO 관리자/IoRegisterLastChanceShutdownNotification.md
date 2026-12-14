---
title: "IoRegisterLastChanceShutdownNotification"
ko: "최후 종료 알림 등록"
kind: function
summary: "IoRegisterLastChanceShutdownNotification 루틴은 모든 파일 시스템이 플러시된 후 시스템이 종료될 때 드라이버가 IRP_MJ_SHUTDOWN IRP를 받도록 등록한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioregisterlastchanceshutdownnotification"
---

## 공식 설명

> The IoRegisterLastChanceShutdownNotification routine registers a driver to receive an IRP_MJ_SHUTDOWN IRP when the system is shut down, after all file systems have been flushed.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows 2000 and later versions of Windows. Not available in Microsoft Windows 98/Me. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | Pointer to the device object of the device for which the driver requests shutdown notification. |  |

## 반환값

IoRegisterLastChanceShutdownNotification returns STATUS_SUCCESS on success, or the appropriate NTSTATUS error code on failure.

## 출처

- Microsoft Learn: [IoRegisterLastChanceShutdownNotification](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioregisterlastchanceshutdownnotification)
