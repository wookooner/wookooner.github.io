---
title: "IoUnregisterPlugPlayNotification"
ko: "PnP 알림 등록 해제(구형)"
kind: function
summary: "이 루틴은 Windows 7 이상 버전에서 더 이상 사용되지 않는다. IoUnregisterPlugPlayNotification 루틴은 PnP 이벤트에 대한 드라이버의 콜백 루틴 등록을 제거한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[IoRegisterPlugPlayNotification]]", "[[IoUnregisterPlugPlayNotificationEx]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iounregisterplugplaynotification"
---

## 공식 설명

> This routine is obsolete in Windows 7 and later versions of Windows. The IoUnregisterPlugPlayNotification routine removes the registration of a driver's callback routine for a PnP event.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `NotificationEntry` | in | Pointer to an opaque value representing the registration to be removed. | [[IoRegisterPlugPlayNotification]] |

## 반환값

IoUnregisterPlugPlayNotification always returns STATUS_SUCCESS if *NotificationEntry* is valid.

## 출처

- Microsoft Learn: [IoUnregisterPlugPlayNotification](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iounregisterplugplaynotification)
