---
title: "PsQuerySystemAvailableCpusCount"
ko: "시스템 사용 가능 CPU 수 조회"
kind: function
summary: "PsQuerySystemAvailableCpusCount 함수는 시스템 프로세스가 사용할 수 있는 CPU의 수를 조회한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Process Manager]]"
related: ["[[PsQuerySystemAvailableCpus]]", "[[PsQueryProcessAvailableCpusCount]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-psquerysystemavailablecpuscount"
---

## 공식 설명

> The PsQuerySystemAvailableCpusCount function queries the count of CPUs that are available to the system process.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL to DISPATCH_LEVEL |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `AvailableCpuCount` | out | Pointer to a buffer that will receive the count of available CPUs to the system process. |  |
| `SequenceNumber` | out | Pointer to a buffer that will receive the current sequence number for the available CPUs to the system process. |  |

## 반환값

PsQuerySystemAvailableCpusCount returns an NTSTATUS value.

## 출처

- Microsoft Learn: [PsQuerySystemAvailableCpusCount](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-psquerysystemavailablecpuscount)
