---
title: "PsGetCurrentThreadId"
ko: "현재 스레드 ID 조회"
kind: function
summary: "PsGetCurrentThreadId 루틴은 현재 스레드를 식별한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetcurrentthreadid"
---

## 공식 설명

> The PsGetCurrentThreadId routine identifies the current thread.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 반환값

The PsGetCurrentThreadId routine returns the thread ID of the current thread.

## 출처

- Microsoft Learn: [PsGetCurrentThreadId](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetcurrentthreadid)
