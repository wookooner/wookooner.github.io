---
title: "IoSetActivityIdThread"
ko: "스레드 활동 ID 설정"
kind: function
summary: "IoSetActivityIdThread 루틴은 활동 ID를 현재 스레드와 연결하며, 드라이버가 추적을 인식하고 작업자 스레드에서 I/O를 발행할 때 사용해야 한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iosetactivityidthread"
---

## 공식 설명

> The IoSetActivityIdThread routine associates an activity ID with the current thread. Drivers should use this routine when they are tracing aware and are issuing I/O on a worker thread.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with  Windows 8. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ActivityId` |  |  |  |

## 반환값

The activity ID that was previously set on the thread.

## 출처

- Microsoft Learn: [IoSetActivityIdThread](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iosetactivityidthread)
