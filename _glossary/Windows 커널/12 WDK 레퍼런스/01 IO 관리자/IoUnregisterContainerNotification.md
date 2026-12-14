---
title: "IoUnregisterContainerNotification"
ko: "컨테이너 알림 등록 해제"
kind: function
summary: "IoUnregisterContainerNotification 루틴은 이전에 IoRegisterContainerNotification 루틴으로 만든 컨테이너 알림 등록을 취소한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iounregistercontainernotification"
---

## 공식 설명

> The IoUnregisterContainerNotification routine cancels a container notification registration that was previously created by the IoRegisterContainerNotification routine.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows 7 and later versions of the Windows operating system. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `CallbackRegistration` | in | A pointer to a callback registration object that was created by a previous call to IoRegisterContainerNotification. |  |

## 출처

- Microsoft Learn: [IoUnregisterContainerNotification](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iounregistercontainernotification)
