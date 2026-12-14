---
title: "PsQueryProcessAvailableCpusCount"
ko: "프로세스 사용 가능 CPU 수 조회"
kind: function
summary: "PsQueryProcessAvailableCpusCount 함수는 지정한 프로세스가 실행될 수 있는 CPU의 수를 조회한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Process Manager]]"
related: ["[[PsQueryProcessAvailableCpus]]", "[[PsQuerySystemAvailableCpusCount]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-psqueryprocessavailablecpuscount"
---

## 공식 설명

> The PsQueryProcessAvailableCpusCount function queries the count of CPUs that are available for a given process to run on.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL to DISPATCH_LEVEL |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Process` | in | Pointer to a process (PEPROCESS). |  |
| `AvailableCpuCount` | out | Pointer to a buffer that will receive the count of available CPUs to the given process. |  |
| `SequenceNumber` | out | Pointer to a buffer that will receive the current sequence number for the available CPUs to the given process. |  |

## 반환값

PsQueryProcessAvailableCpusCount returns an NTSTATUS value.

## 출처

- Microsoft Learn: [PsQueryProcessAvailableCpusCount](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-psqueryprocessavailablecpuscount)
