---
title: "PsSetCreateThreadNotifyRoutine"
ko: "스레드 생성·삭제 콜백 등록"
kind: function
summary: "새 스레드가 생성되거나 삭제될 때 알림을 받는 드라이버 제공 콜백을 등록한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Process Manager]]"
related: ["[[PsGetCurrentProcessId]]", "[[PsGetCurrentThreadId]]", "[[PsIsSystemThread]]", "[[PsRemoveCreateThreadNotifyRoutine]]", "[[PsSetCreateProcessNotifyRoutine]]", "[[PsSetLoadImageNotifyRoutine]]", "[[PCREATE_THREAD_NOTIFY_ROUTINE]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetcreatethreadnotifyroutine"
---

## 공식 설명

> The PsSetCreateThreadNotifyRoutine routine registers a driver-supplied callback that is subsequently notified when a new thread is created and when such a thread is deleted.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `NotifyRoutine` | in | A pointer to the driver's implementation of PCREATE_THREAD_NOTIFY_ROUTINE routine. | [[PCREATE_THREAD_NOTIFY_ROUTINE]] |

## 반환값

PsSetCreateThreadNotifyRoutine either returns STATUS_SUCCESS or it returns STATUS_INSUFFICIENT_RESOURCES if it failed the callback registration.

## 출처

- Microsoft Learn: [PsSetCreateThreadNotifyRoutine](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetcreatethreadnotifyroutine)
