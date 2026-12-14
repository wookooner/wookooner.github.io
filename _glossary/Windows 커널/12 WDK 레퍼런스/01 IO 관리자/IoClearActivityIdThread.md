---
title: "IoClearActivityIdThread"
ko: "스레드 활동 ID 지우기"
kind: function
summary: "IoClearActivityIdThread 루틴은 현재 스레드의 활동 ID를 지운다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioclearactivityidthread"
---

## 공식 설명

> The IoClearActivityIdThread routine clears the activity ID of the current thread.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with  Windows 8. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `OriginalId` | in | The activity ID that was previously set on the thread. |  |

## 출처

- Microsoft Learn: [IoClearActivityIdThread](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioclearactivityidthread)
