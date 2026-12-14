---
title: "PsQueryProcessAvailableCpus"
ko: "프로세스 사용 가능 CPU 조회"
kind: function
summary: "PsQueryProcessAvailableCpus 함수는 지정한 프로세스가 실행될 수 있는 CPU 집합을 조회한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Process Manager]]"
related: ["[[PsQueryProcessAvailableCpusCount]]", "[[PsQuerySystemAvailableCpus]]", "[[KeQueryActiveGroupCount]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-psqueryprocessavailablecpus"
---

## 공식 설명

> The PsQueryProcessAvailableCpus function queries the set of CPUs that are available for a given process to run on.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL to DISPATCH_LEVEL |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Process` | in | Pointer to a process (PEPROCESS). |  |
| `Affinity` | in, out | Pointer to an extended affinity object (PKAFFINITY_EX) that will receive the set of available CPUs for the process. |  |
| `ObservedSequenceNumber` | in, optional | Optionally supplies a pointer to the most recent sequence number observed by the caller through a previous call to this routine. |  |
| `SequenceNumber` | out | Pointer to a buffer that will receive the current sequence number for the available CPUs to the given process. |  |

## 반환값

PsQueryProcessAvailableCpus returns one of the following NTSTATUS values: | Return code | Description | |-------------|-------------| | STATUS_SUCCESS | The query was completed successfully. | | STATUS_INVALID_PARAMETER | Any of the required buffers is NULL. | | STATUS_NO_WORK_DONE | The given…

## 출처

- Microsoft Learn: [PsQueryProcessAvailableCpus](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-psqueryprocessavailablecpus)
