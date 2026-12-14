---
title: "KeStallExecutionProcessor"
ko: "프로세서 실행 지연"
kind: function
summary: "wdm.h의 KeStallExecutionProcessor 루틴은 현재 프로세서에서 호출자를 지정한 시간 간격 동안 지연시킨다."
defined_in: "wdm.h · Hal.dll"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kestallexecutionprocessor"
---

## 공식 설명

> The KeStallExecutionProcessor routine in wdm.h stalls the caller on the current processor for a specified time interval.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | Hal.lib · Hal.dll |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `MicroSeconds` | in | Specifies the number of microseconds to stall. |  |

## 반환값

None

## 출처

- Microsoft Learn: [KeStallExecutionProcessor](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kestallexecutionprocessor)
