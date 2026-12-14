---
title: "PsSetCreateProcessNotifyRoutine"
ko: "프로세스 생성 알림 루틴 등록"
kind: function
summary: "PsSetCreateProcessNotifyRoutine 루틴은 프로세스가 생성되거나 삭제될 때마다 호출되는 루틴 목록에 드라이버가 제공한 콜백 루틴을 추가하거나 제거한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Process Manager]]"
related: ["[[PCREATE_PROCESS_NOTIFY_ROUTINE]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetcreateprocessnotifyroutine"
---

## 공식 설명

> The PsSetCreateProcessNotifyRoutine routine adds a driver-supplied callback routine to, or removes it from, a list of routines to be called whenever a process is created or deleted.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `NotifyRoutine` | in | Specifies the entry point of a caller-supplied process-creation callback routine. |  |
| `Remove` | in | Indicates whether the routine specified by NotifyRoutine should be added to or removed from the system's list of notification routines. |  |

## 반환값

PsSetCreateProcessNotifyRoutine can return one of the following: Return code Description STATUS_SUCCESS The given NotifyRoutine is now registered with the system.

## 출처

- Microsoft Learn: [PsSetCreateProcessNotifyRoutine](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetcreateprocessnotifyroutine)
