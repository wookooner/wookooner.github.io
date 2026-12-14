---
title: "PsQueryTotalCycleTimeProcess"
ko: "프로세스 누적 사이클 시간 반환"
kind: function
summary: "PsQueryTotalCycleTimeProcess 루틴은 지정한 프로세스의 누적 사이클 시간을 반환한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-psquerytotalcycletimeprocess"
---

## 공식 설명

> The PsQueryTotalCycleTimeProcess routine returns the accumulated cycle time for the specified process.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | Ntoskrnl.lib |
| 최소 지원 | Available in Windows 8 and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Process` | in, out | A pointer to an EPROCESS structure that serves as the kernel object for the process. |  |
| `CycleTimeStamp` | out | A pointer to a ULONG64 variable to which the routine writes the current cycle counter value for the process. |  |

## 반환값

PsQueryTotalCycleTimeProcess returns the accumulated cycle time for the specified process.

## 출처

- Microsoft Learn: [PsQueryTotalCycleTimeProcess](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-psquerytotalcycletimeprocess)
