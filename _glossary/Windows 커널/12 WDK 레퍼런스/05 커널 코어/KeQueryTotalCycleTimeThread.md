---
title: "KeQueryTotalCycleTimeThread"
ko: "스레드 누적 사이클 시간 반환"
kind: function
summary: "KeQueryTotalCycleTimeThread 루틴은 지정한 스레드의 누적 사이클 시간을 반환한다."
defined_in: "wdm.h"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequerytotalcycletimethread"
---

## 공식 설명

> The KeQueryTotalCycleTimeThread routine returns the accumulated cycle time for the specified thread.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Available in Windows 8 and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Thread` | in, out | A pointer to a dispatcher object of type KTHREAD. |  |
| `CycleTimeStamp` | out | A pointer to the cycle counter value at the time of the query. |  |

## 반환값

The accumulated cycle time for the thread.

## 출처

- Microsoft Learn: [KeQueryTotalCycleTimeThread](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequerytotalcycletimethread)
