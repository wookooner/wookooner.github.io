---
title: "IoTransferActivityId"
ko: "활동 ID 전송 이벤트 기록"
kind: function
summary: "IoTransferActivityId 루틴은 호출자를 대신하여 I/O 추적 공급자를 사용해 ETW 전송 이벤트를 기록한다. 이를 통해 드라이버는 특정 공급자를 활성화하지 않고도 관련된 두 활동 ID를 연결할 수 있다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iotransferactivityid"
---

## 공식 설명

> The IoTransferActivityId routine logs an ETW transfer event using the I/O tracing provider on behalf of the caller. This allows a driver to associate two related activity IDs without requiring a specific provider to be enabled.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with  Windows 8. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ActivityId` | in | The source activity ID. |  |
| `RelatedActivityId` | in | The new activity ID to be transferred from the source activity ID. |  |

## 출처

- Microsoft Learn: [IoTransferActivityId](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iotransferactivityid)
