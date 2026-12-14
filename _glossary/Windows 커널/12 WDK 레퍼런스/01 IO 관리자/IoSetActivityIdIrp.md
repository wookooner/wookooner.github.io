---
title: "IoSetActivityIdIrp"
ko: "IRP 활동 ID 설정"
kind: function
summary: "IoSetActivityIdIrp 루틴은 활동 ID를 IRP와 연결한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iosetactivityidirp"
---

## 공식 설명

> The IoSetActivityIdIrp routine associates an activity ID with an IRP.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | Any level if a GUID is passed in, otherwise PASSIVE_LEVEL. |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with  Windows 8. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Irp` | in | The IRP to associate the activity ID with. |  |
| `Guid` | in, optional | A pointer to the GUID that represents the ID to store in the IRP. |  |

## 반환값

IoSetActivityIdIrp returns STATUS_SUCCESS if the call is successful.

## 출처

- Microsoft Learn: [IoSetActivityIdIrp](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iosetactivityidirp)
