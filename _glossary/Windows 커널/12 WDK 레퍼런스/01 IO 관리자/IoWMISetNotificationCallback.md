---
title: "IoWMISetNotificationCallback"
ko: "WMI 이벤트 알림 콜백 등록"
kind: function
summary: "IoWMISetNotificationCallback 루틴은 WMI 이벤트에 대한 알림 콜백을 등록한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[IoWMIOpenBlock]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmisetnotificationcallback"
---

## 공식 설명

> The IoWMISetNotificationCallback routine registers a notification callback for a WMI event.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Object` | in, out | Pointer to a WMI data block object. | [[IoWMIOpenBlock]] |
| `Callback` | in | Pointer to a function of the form: cpp XxxWmiNotificationCallback(PVOID Wnode, PVOID Context); WMI calls this function to notify the caller that the specified event has occurred. |  |
| `Context` | in, optional | Specifies the value that WMI passes to the callback routine when the event occurs. |  |

## 반환값

This routine returns STATUS_SUCCESS on success, and the appropriate NTSTATUS error code on failure.

## 출처

- Microsoft Learn: [IoWMISetNotificationCallback](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmisetnotificationcallback)
