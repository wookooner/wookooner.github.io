---
title: "ZwWaitForSingleObject"
ko: "단일 객체 대기"
kind: function
summary: "ZwWaitForSingleObject 루틴에 대한 설명이다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Object Manager]]"
related: ["[[IoCreateNotificationEvent]]", "[[IoCreateSynchronizationEvent]]", "[[KeClearEvent]]", "[[KeResetEvent]]", "[[KeSetEvent]]", "[[KeWaitForSingleObject]]", "[[ZwClose]]", "[[ZwCreateEvent]]", "[[ZwSetEvent]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwwaitforsingleobject"
---

## 공식 설명

> Learn more about the ZwWaitForSingleObject routine.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Handle` | in | A handle to the object. |  |
| `Alertable` | in | A boolean value that specifies whether the wait is alertable. |  |
| `Timeout` | in, optional | An optional pointer to a time-out value that specifies the absolute or relative time at which the wait is to be completed. |  |

## 반환값

ZwWaitForSingleObject can return one of the following possible status codes: | Return code | Description | | ----------- | ----------- | | STATUS_ACCESS_DENIED | The caller didn't have the required privileges to the event specified by the Handle parameter. | | STATUS_ALERTED | The wait was aborted…

## 출처

- Microsoft Learn: [ZwWaitForSingleObject](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwwaitforsingleobject)
