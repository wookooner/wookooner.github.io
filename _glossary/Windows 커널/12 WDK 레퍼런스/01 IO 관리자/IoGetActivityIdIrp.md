---
title: "IoGetActivityIdIrp"
ko: "IRP 활동 ID 조회"
kind: function
summary: "IoGetActivityIdIrp 루틴은 IRP와 연결된 현재 활동 ID를 가져온다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iogetactivityidirp"
---

## 공식 설명

> The IoGetActivityIdIrp routine retrieves the current activity ID associated with an IRP.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 8. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Irp` | in | The IRP from which to retrieve the activity ID. |  |
| `Guid` | out | A pointer to a location to store the retrieved GUID. |  |

## 반환값

IoGetActivityIdIrp returns STATUS_SUCCESS if the call is successful.

## 출처

- Microsoft Learn: [IoGetActivityIdIrp](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iogetactivityidirp)
