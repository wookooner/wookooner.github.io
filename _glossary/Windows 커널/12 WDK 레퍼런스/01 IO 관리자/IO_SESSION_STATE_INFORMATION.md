---
title: "IO_SESSION_STATE_INFORMATION"
ko: "세션 상태 정보"
kind: struct
summary: "IO_SESSION_STATE_INFORMATION 구조체는 사용자 세션의 상태에 대한 정보를 담는다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_session_state_information"
---

## 공식 설명

> The IO_SESSION_STATE_INFORMATION structure contains information about the state of a user session.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Supported in Windows 7 and later versions of the Windows operating system. |

## 필드

- [[IO_SESSION_STATE_INFORMATION.SessionId|SessionId]] — 세션 ID
- [[IO_SESSION_STATE_INFORMATION.SessionState|SessionState]] — 세션 상태
- [[IO_SESSION_STATE_INFORMATION.LocalSession|LocalSession]] — 로컬 세션 여부

## 출처

- Microsoft Learn: [IO_SESSION_STATE_INFORMATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_session_state_information)
