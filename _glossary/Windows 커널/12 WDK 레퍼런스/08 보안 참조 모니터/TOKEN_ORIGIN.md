---
title: "TOKEN_ORIGIN"
ko: "토큰 출처 정보"
kind: struct
summary: "TOKEN_ORIGIN 구조체는 로그온 세션의 출처에 대한 정보를 담는다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Security Reference Monitor]]"
related: ["[[ACL]]", "[[SID]]", "[[SeFilterToken]]", "[[SeQueryInformationToken]]", "[[SeTokenIsRestricted]]", "[[TOKEN_INFORMATION_CLASS]]", "[[ZwQueryInformationToken]]", "[[ZwSetInformationToken]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_token_origin"
---

## 공식 설명

> The TOKEN_ORIGIN structure contains information about the origin of the logon session.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| 최소 지원 | Windows Server 2003 |

## 필드

- [[TOKEN_ORIGIN.OriginatingLogonSession|OriginatingLogonSession]] — 원본 로그온 세션

## 출처

- Microsoft Learn: [TOKEN_ORIGIN](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_token_origin)
