---
title: "PsUnregisterSiloMonitor"
ko: "Silo 모니터 등록 해제"
kind: function
summary: "이 루틴은 서버 silo 모니터의 등록을 해제한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psunregistersilomonitor"
---

## 공식 설명

> This routine unregisters a server silo monitor.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 최소 지원 | Windows 10, version 1607 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Monitor` | in | The server silo monitor to unregister. |  |

## 출처

- Microsoft Learn: [PsUnregisterSiloMonitor](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psunregistersilomonitor)
