---
title: "PsGetThreadProcessId"
ko: "스레드의 프로세스 ID 조회"
kind: function
summary: "PsGetThreadProcessId 루틴은 지정한 스레드의 프로세스와 연결된 프로세스 식별자를 반환한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Process Manager]]"
related: ["[[PsGetProcessId]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetthreadprocessid"
---

## 공식 설명

> The PsGetThreadProcessId routine returns the process identifier that is associated with a specified thread's process.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows Vista and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Thread` |  |  |  |

## 반환값

The supplied thread's process's process ID.

## 출처

- Microsoft Learn: [PsGetThreadProcessId](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetthreadprocessid)
