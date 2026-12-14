---
title: "PsQuerySystemAvailableCpus"
ko: "시스템 사용 가능 CPU 조회"
kind: function
summary: "PsQuerySystemAvailableCpus 함수는 시스템 프로세스가 사용할 수 있는 CPU 집합을 조회한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Process Manager]]"
related: ["[[PsQuerySystemAvailableCpusCount]]", "[[PsQueryProcessAvailableCpus]]", "[[KeQueryActiveGroupCount]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-psquerysystemavailablecpus"
---

## 공식 설명

> The PsQuerySystemAvailableCpus function queries the set of CPUs that are available to the system process.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL to DISPATCH_LEVEL |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Affinity` | in, out | Pointer to an extended affinity object (PKAFFINITY_EX) that will receive the set of available CPUs for the system process. |  |
| `ObservedSequenceNumber` | in, optional | Optional pointer to the most recent sequence number observed by the caller through a previous call to this routine. |  |
| `SequenceNumber` | out | Pointer to a buffer which will receive the current sequence number for the available CPUs to the system process. |  |

## 반환값

PsQuerySystemAvailableCpus returns one of the following NTSTATUS values: | Return code | Description | |-------------|-------------| | STATUS_SUCCESS | The query was completed successfully. | | STATUS_INVALID_PARAMETER | Any of the required buffers is NULL. | | STATUS_NO_WORK_DONE | The given…

## 출처

- Microsoft Learn: [PsQuerySystemAvailableCpus](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-psquerysystemavailablecpus)
