---
title: "PCREATE_THREAD_NOTIFY_ROUTINE"
ko: "스레드 생성 알림 콜백"
kind: function
summary: "스레드가 생성되거나 삭제될 때 호출자에게 알리기 위해 드라이버가 구현하는 콜백 루틴이다."
defined_in: "각 드라이버가 구현 (프로토타입: ntddk.h)"
decl: driver_impl
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nc-ntddk-pcreate_thread_notify_routine"
---

## 공식 설명

> A callback routine implemented by a driver to notify the caller when a thread is created or deleted.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <=APC_LEVEL |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ProcessId` | in | The process ID of the process. |  |
| `ThreadId` | in | The thread ID of the thread. |  |
| `Create` | in | Indicates whether the thread was created (TRUE) or deleted (FALSE). |  |

## 출처

- Microsoft Learn: [PCREATE_THREAD_NOTIFY_ROUTINE](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nc-ntddk-pcreate_thread_notify_routine)
