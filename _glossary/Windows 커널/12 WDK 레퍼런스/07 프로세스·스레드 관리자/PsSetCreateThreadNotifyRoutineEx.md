---
title: "PsSetCreateThreadNotifyRoutineEx"
ko: "스레드 생성 알림 루틴 등록(확장)"
kind: function
summary: "PsSetCreateThreadNotifyRoutineEx 루틴은 새 스레드가 생성될 때와 해당 스레드가 삭제될 때 알림을 받는 드라이버 제공 콜백을 등록한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Process Manager]]"
related: ["[[PCREATE_THREAD_NOTIFY_ROUTINE]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetcreatethreadnotifyroutineex"
---

## 공식 설명

> The PsSetCreateThreadNotifyRoutineEx routine registers a driver-supplied callback that is subsequently notified when a new thread is created and when such a thread is deleted.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 10. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `NotifyType` | in | A PSCREATETHREADNOTIFYTYPE value that indicates the type of thread notification. |  |
| `NotifyInformation` | in | Provides the address of the notification information for the specified type of thread notification. | [[PCREATE_THREAD_NOTIFY_ROUTINE]] |

## 반환값

PsSetCreateThreadNotifyRoutineEx either returns STATUS_SUCCESS or it returns STATUS_INSUFFICIENT_RESOURCES if it failed the callback registration.

## 출처

- Microsoft Learn: [PsSetCreateThreadNotifyRoutineEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetcreatethreadnotifyroutineex)
