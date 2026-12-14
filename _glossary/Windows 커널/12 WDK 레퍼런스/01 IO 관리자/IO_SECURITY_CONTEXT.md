---
title: "IO_SECURITY_CONTEXT"
ko: "I/O 보안 컨텍스트"
kind: struct
summary: "IO_SECURITY_CONTEXT 구조체는 IRP_MJ_CREATE 요청의 보안 컨텍스트를 나타낸다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_security_context"
---

## 공식 설명

> The IO_SECURITY_CONTEXT structure represents the security context of an IRP_MJ_CREATE request.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 필드

- [[IO_SECURITY_CONTEXT.SecurityQos|SecurityQos]] — 보안 QoS
- [[IO_SECURITY_CONTEXT.AccessState|AccessState]] — 액세스 상태
- [[IO_SECURITY_CONTEXT.DesiredAccess|DesiredAccess]] — 요청 액세스 권한
- [[IO_SECURITY_CONTEXT.FullCreateOptions|FullCreateOptions]] — 전체 생성 옵션

## 출처

- Microsoft Learn: [IO_SECURITY_CONTEXT](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_security_context)
