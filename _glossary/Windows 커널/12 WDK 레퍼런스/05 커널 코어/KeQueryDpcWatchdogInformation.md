---
title: "KeQueryDpcWatchdogInformation"
ko: "DPC 워치독 타이머 값 반환"
kind: function
summary: "KeQueryDpcWatchdogInformation 루틴은 현재 프로세서의 DPC(deferred procedure call) 워치독 타이머 값을 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequerydpcwatchdoginformation"
---

## 공식 설명

> The KeQueryDpcWatchdogInformation routine returns the deferred procedure call (DPC) watchdog timer values for the current processor.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows Vista. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `WatchdogInformation` | out | A pointer to a caller-supplied KDPC_WATCHDOG_INFORMATION structure. |  |

## 반환값

KeQueryDpcWatchdogInformation returns an NTSTATUS value.

## 출처

- Microsoft Learn: [KeQueryDpcWatchdogInformation](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequerydpcwatchdoginformation)
