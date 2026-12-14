---
title: "IO_SESSION_CONNECT_INFO"
ko: "세션 연결 정보"
kind: struct
summary: "IO_SESSION_CONNECT_INFO 구조체는 사용자 세션에 대한 정보를 제공한다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_session_connect_info"
---

## 공식 설명

> The IO_SESSION_CONNECT_INFO structure provides information about a user session.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Supported in Windows 7 and later versions of the Windows operating system. |

## 필드

- [[IO_SESSION_CONNECT_INFO.SessionId|SessionId]] — 세션 ID
- [[IO_SESSION_CONNECT_INFO.LocalSession|LocalSession]] — 로컬 세션 여부

## 출처

- Microsoft Learn: [IO_SESSION_CONNECT_INFO](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_session_connect_info)
