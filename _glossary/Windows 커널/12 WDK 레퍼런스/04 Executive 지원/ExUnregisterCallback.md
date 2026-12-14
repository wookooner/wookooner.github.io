---
title: "ExUnregisterCallback"
ko: "콜백 루틴 등록 해제"
kind: function
summary: "ExUnregisterCallback 루틴은 이전에 콜백 객체에 등록한 콜백 루틴을 알림 과정에서 호출할 루틴 목록에서 제거한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exunregistercallback"
---

## 공식 설명

> The ExUnregisterCallback routine removes a callback routine previously registered with a callback object from the list of routines to be called during the notification process.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `CallbackRegistration` | in, out | Specifies the callback routine to unregister. |  |

## 출처

- Microsoft Learn: [ExUnregisterCallback](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exunregistercallback)
