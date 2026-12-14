---
title: "PS_AVAILABLE_CPUS_CHANGE_CALLBACK"
ko: "사용 가능 CPU 변경 콜백"
kind: function
summary: "PS_AVAILABLE_CPUS_CHANGE_CALLBACK 함수는 사용 가능한 CPU 집합이 변경될 때 호출되는 콜백 루틴이다."
defined_in: "wdm.h"
decl: wdm
module: "[[Process Manager]]"
related: ["[[PsRegisterProcessAvailableCpusChangeNotification]]", "[[PsRegisterSystemAvailableCpusChangeNotification]]", "[[PsUnregisterAvailableCpusChangeNotification]]", "[[PsQueryProcessAvailableCpus]]", "[[PsQuerySystemAvailableCpus]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ps_available_cpus_change_callback"
---

## 공식 설명

> The PS_AVAILABLE_CPUS_CHANGE_CALLBACK function is a callback routine that is called when the set of available CPUs changes.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL to DISPATCH_LEVEL |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Context` | in, optional | A pointer to driver-defined context information that was specified when the callback was registered with PsRegisterProcessAvailableCpusChangeNotification or PsRegisterSystemAvailableCpusChangeNotification. | [[PsRegisterProcessAvailableCpusChangeNotification]], [[PsRegisterSystemAvailableCpusChangeNotification]] |
| `SequenceNumber` | in | The current sequence number for the available CPUs. |  |

## 출처

- Microsoft Learn: [PS_AVAILABLE_CPUS_CHANGE_CALLBACK](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ps_available_cpus_change_callback)
