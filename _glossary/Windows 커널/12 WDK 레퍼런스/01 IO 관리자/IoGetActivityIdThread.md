---
title: "IoGetActivityIdThread"
ko: "스레드 활동 ID 조회"
kind: function
summary: "IoGetActivityIdThread 루틴은 현재 스레드와 연결된 활동 ID를 반환한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iogetactivityidthread"
---

## 공식 설명

> The IoGetActivityIdThread routine returns the activity ID associated with the current thread.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with  Windows 8. |

## 반환값

The activity ID associated with the current thread.

## 출처

- Microsoft Learn: [IoGetActivityIdThread](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iogetactivityidthread)
