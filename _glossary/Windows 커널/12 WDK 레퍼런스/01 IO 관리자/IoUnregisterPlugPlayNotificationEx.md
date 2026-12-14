---
title: "IoUnregisterPlugPlayNotificationEx"
ko: "PnP 알림 등록 해제(Ex)"
kind: function
summary: "IoUnregisterPlugPlayNotificationEx 루틴은 Plug and Play(PnP) 이벤트 알림에 대한 드라이버의 콜백 루틴 등록을 취소한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[IoRegisterPlugPlayNotification]]", "[[IoUnregisterPlugPlayNotification]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iounregisterplugplaynotificationex"
---

## 공식 설명

> The IoUnregisterPlugPlayNotificationEx routine cancels the registration of a driver's callback routine for notifications of Plug and Play (PnP) events.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 7. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `NotificationEntry` | in | A pointer to an opaque value that represents the registration to cancel. | [[IoRegisterPlugPlayNotification]] |

## 반환값

IoUnregisterPlugPlayNotificationEx returns STATUS_SUCCESS if the *NotificationEntry* parameter is valid.

## 출처

- Microsoft Learn: [IoUnregisterPlugPlayNotificationEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iounregisterplugplaynotificationex)
