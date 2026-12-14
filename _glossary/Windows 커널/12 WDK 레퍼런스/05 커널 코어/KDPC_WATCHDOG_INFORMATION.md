---
title: "KDPC_WATCHDOG_INFORMATION"
ko: "DPC 워치독 정보"
kind: struct
summary: "KDPC_WATCHDOG_INFORMATION 구조체는 현재 지연된 프로시저 호출(DPC)의 시간 제한 정보를 담는다."
defined_in: "wdm.h"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_kdpc_watchdog_information"
---

## 공식 설명

> The KDPC_WATCHDOG_INFORMATION structure holds time-out information about the current deferred procedure call (DPC).

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Available starting with Windows Vista. |

## 필드

- [[KDPC_WATCHDOG_INFORMATION.DpcTimeLimit|DpcTimeLimit]] — DPC 단일 시간 제한
- [[KDPC_WATCHDOG_INFORMATION.DpcTimeCount|DpcTimeCount]] — DPC 남은 시간
- [[KDPC_WATCHDOG_INFORMATION.DpcWatchdogLimit|DpcWatchdogLimit]] — DPC 시퀀스 총 시간 제한
- [[KDPC_WATCHDOG_INFORMATION.DpcWatchdogCount|DpcWatchdogCount]] — DPC 시퀀스 남은 시간
- [[KDPC_WATCHDOG_INFORMATION.Reserved|Reserved]] — 시스템 예약

## 출처

- Microsoft Learn: [KDPC_WATCHDOG_INFORMATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_kdpc_watchdog_information)
