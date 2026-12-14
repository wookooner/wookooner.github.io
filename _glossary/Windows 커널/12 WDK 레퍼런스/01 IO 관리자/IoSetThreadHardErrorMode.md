---
title: "IoSetThreadHardErrorMode"
ko: "스레드 하드 오류 모드 설정"
kind: function
summary: "IoSetThreadHardErrorMode 루틴은 현재 스레드의 하드 오류 보고를 활성화하거나 비활성화한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iosetthreadharderrormode"
---

## 공식 설명

> The IoSetThreadHardErrorMode routine enables or disables hard error reporting for the current thread.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Microsoft Windows 2000 and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `EnableHardErrors` | in | Specifies whether hard error reporting to the user should be enabled or disabled for this thread. |  |

## 반환값

IoSetThreadHardErrorMode returns TRUE if hard errors were enabled from this thread before this routine completed execution.

## 출처

- Microsoft Learn: [IoSetThreadHardErrorMode](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iosetthreadharderrormode)
