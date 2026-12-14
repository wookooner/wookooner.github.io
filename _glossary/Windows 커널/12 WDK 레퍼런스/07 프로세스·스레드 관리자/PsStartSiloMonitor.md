---
title: "PsStartSiloMonitor"
ko: "Silo 모니터 시작"
kind: function
summary: "이 루틴은 서버 silo 모니터를 시작하려고 시도한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psstartsilomonitor"
---

## 공식 설명

> This routine tries to start the server silo monitor.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 최소 지원 | Windows 10, version 1607 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Monitor` | in | A pointer to the silo monitor. |  |

## 반환값

The following NT status codes are returned.

## 출처

- Microsoft Learn: [PsStartSiloMonitor](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psstartsilomonitor)
