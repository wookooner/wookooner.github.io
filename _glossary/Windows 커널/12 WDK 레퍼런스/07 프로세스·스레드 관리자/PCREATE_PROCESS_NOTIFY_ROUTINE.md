---
title: "PCREATE_PROCESS_NOTIFY_ROUTINE"
ko: "프로세스 생성 알림 콜백"
kind: function
summary: "드라이버가 시스템 전체의 프로세스 생성과 삭제를 드라이버의 내부 상태에 대해 추적하기 위해 구현하는 프로세스 생성 콜백이다."
defined_in: "각 드라이버가 구현 (프로토타입: ntddk.h)"
decl: driver_impl
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nc-ntddk-pcreate_process_notify_routine"
---

## 공식 설명

> Process-creation callback implemented by a driver to track the system-wide creation and deletion of processes against the driver's internal state.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ParentId` | in | The process ID of the parent process. |  |
| `ProcessId` | in | The process ID of the process. |  |
| `Create` | in | Indicates whether the process was created (TRUE) or deleted (FALSE). |  |

## 출처

- Microsoft Learn: [PCREATE_PROCESS_NOTIFY_ROUTINE](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nc-ntddk-pcreate_process_notify_routine)
