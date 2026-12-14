---
title: "PsRegisterSystemAvailableCpusChangeNotification"
ko: "시스템 CPU 변경 알림 등록"
kind: function
summary: "PsRegisterSystemAvailableCpusChangeNotification 함수는 시스템 프로세스가 사용할 수 있는 CPU가 변경될 때 호출될 콜백을 등록한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Process Manager]]"
related: ["[[PsUnregisterAvailableCpusChangeNotification]]", "[[PsRegisterProcessAvailableCpusChangeNotification]]", "[[PS_AVAILABLE_CPUS_CHANGE_CALLBACK]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-psregistersystemavailablecpuschangenotification"
---

## 공식 설명

> The PsRegisterSystemAvailableCpusChangeNotification function registers a callback to be called when the CPUs that are available to the system process undergo a change.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Callback` | in | Pointer to the callback function to be called. | [[PS_AVAILABLE_CPUS_CHANGE_CALLBACK]] |
| `Context` | in, optional | Supplies a context parameter that will be passed to the callback function. |  |
| `ObservedSequenceNumber` | in, optional | Optional pointer to the most recent available CPUs sequence number observed by the caller. |  |
| `RegistrationHandle` | out | Pointer to a buffer that upon success receives a handle to the callback registration (PS_AVAILABLE_CPUS_CHANGE_REGISTRATION). |  |

## 반환값

PsRegisterSystemAvailableCpusChangeNotification returns one of the following NTSTATUS values: | Return code | Description | |-------------|-------------| | STATUS_SUCCESS | The callback was registered successfully. | | STATUS_INSUFFICIENT_RESOURCES | The callback could not be registered due to…

## 출처

- Microsoft Learn: [PsRegisterSystemAvailableCpusChangeNotification](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-psregistersystemavailablecpuschangenotification)
