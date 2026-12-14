---
title: "PsRegisterSiloMonitor"
ko: "Silo 모니터 등록"
kind: function
summary: "이 루틴은 서버 silo 이벤트에 대한 알림을 받을 수 있는 서버 silo 모니터를 등록한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Process Manager]]"
related: ["[[PsStartSiloMonitor]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psregistersilomonitor"
---

## 공식 설명

> This routine registers a server silo monitor that can receive notifications about server silo events.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 최소 지원 | Windows 10, version 1607 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Registration` | in | Specifies the server silo monitor to be registered, of type SILO_MONITOR_REGISTRATION. |  |
| `ReturnedMonitor` | out | Receives a pointer to the monitor. |  |

## 반환값

The following NT status codes are returned: | Return code | Description | |---|---| | STATUS_INVALID_PARAMETER | The version specified in ntddk.h does not match SILO_MONITOR_REGISTRATION_VERSION, the component name is not specified, or the terminate callback is not supplied. | |…

## 출처

- Microsoft Learn: [PsRegisterSiloMonitor](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psregistersilomonitor)
