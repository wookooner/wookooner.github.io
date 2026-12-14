---
title: "IoUnregisterShutdownNotification"
ko: "종료 알림 등록 해제"
kind: function
summary: "IoUnregisterShutdownNotification 루틴은 등록된 드라이버를 종료 알림 큐에서 제거한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iounregistershutdownnotification"
---

## 공식 설명

> The IoUnregisterShutdownNotification routine removes a registered driver from the shutdown notification queue.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | Pointer to the driver's device object. |  |

## 출처

- Microsoft Learn: [IoUnregisterShutdownNotification](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iounregistershutdownnotification)
