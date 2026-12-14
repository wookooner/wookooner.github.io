---
title: "SeEtwWriteKMCveEvent"
ko: "커널 모드 CVE 이벤트 기록"
kind: function
summary: "SeEtwWriteKMCveEvent 함수는 커널 모드 드라이버에서 보안 취약점 악용 시도가 감지될 때 이벤트를 게시하는 추적 함수이다."
defined_in: "wdm.h · Ntoskrnl.exe"
decl: wdm
module: "[[Security Reference Monitor]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-seetwwritekmcveevent"
---

## 공식 설명

> The SeEtwWriteKMCveEvent function is a tracing function for publishing events when an attempted security vulnerability exploit is detected in your kernel-mode drivers.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 라이브러리 | Ntoskrnl.lib · Ntoskrnl.exe |
| 최소 지원 | Available in Windows 10 and later versions of Windows |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `CveId` | in | A pointer to a string mentioning the CVE-ID associated with the vulnerability for which this event is being raised. |  |
| `AdditionalDetails` | in, optional | A pointer to a string giving additional details that the event producer may want to provide to the consumer of this event. |  |

## 반환값

SeEtwWriteKMCveEvent returns one of the following values: | Return code | Description | |---|---| | STATUS_SUCCESS | The driver was successfully published | | ERROR_INVALID_PARAMETER | Invalid pointer to CVE-ID passed.

## 출처

- Microsoft Learn: [SeEtwWriteKMCveEvent](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-seetwwritekmcveevent)
