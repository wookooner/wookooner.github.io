---
title: "PCREATE_PROCESS_NOTIFY_ROUTINE_EX"
ko: "프로세스 생성 알림 콜백(확장)"
kind: function
summary: "프로세스가 생성되거나 종료될 때 호출자에게 알리기 위해 드라이버가 구현하는 콜백 루틴이다."
defined_in: "각 드라이버가 구현 (프로토타입: ntddk.h)"
decl: driver_impl
module: "[[Process Manager]]"
related: ["[[IoGetCurrentProcess]]", "[[ObReferenceObjectByHandle]]", "[[PsGetCurrentProcess]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nc-ntddk-pcreate_process_notify_routine_ex"
---

## 공식 설명

> A callback routine implemented by a driver to notify the caller when a process is created or exits.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Process` | _Inout_ | A pointer to the EPROCESS structure that represents the process. | [[IoGetCurrentProcess]], [[ObReferenceObjectByHandle]], [[PsGetCurrentProcess]] |
| `ProcessId` | in | The process ID of the process. |  |
| `CreateInfo` | in, out, optional | A pointer to a PS_CREATE_NOTIFY_INFO structure that contains information about the new process. |  |

## 출처

- Microsoft Learn: [PCREATE_PROCESS_NOTIFY_ROUTINE_EX](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nc-ntddk-pcreate_process_notify_routine_ex)
