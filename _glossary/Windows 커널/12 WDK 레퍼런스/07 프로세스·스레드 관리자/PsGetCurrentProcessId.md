---
title: "PsGetCurrentProcessId"
ko: "현재 프로세스 ID"
kind: function
summary: "현재 스레드가 속한 프로세스를 식별한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Process Manager]]"
related: ["[[IoGetCurrentProcess]]", "[[PsGetCurrentThread]]", "[[PsGetCurrentThreadId]]", "[[PsGetProcessId]]", "[[PsSetCreateProcessNotifyRoutine]]", "[[PsSetCreateThreadNotifyRoutine]]", "[[PsSetLoadImageNotifyRoutine]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetcurrentprocessid"
---

## 공식 설명

> The PsGetCurrentProcessId routine identifies the current thread's process.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

## 반환값

PsGetCurrentProcessId returns the process ID of the process that created the current thread.

## 출처

- Microsoft Learn: [PsGetCurrentProcessId](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetcurrentprocessid)
