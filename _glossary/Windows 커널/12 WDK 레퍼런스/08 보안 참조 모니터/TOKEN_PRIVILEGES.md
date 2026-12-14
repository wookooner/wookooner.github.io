---
title: "TOKEN_PRIVILEGES"
ko: "토큰 권한 집합"
kind: struct
summary: "TOKEN_PRIVILEGES는 액세스 토큰의 권한 집합에 대한 정보를 담는다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Security Reference Monitor]]"
related: ["[[SID]]", "[[SeFilterToken]]", "[[SeQueryInformationToken]]", "[[TOKEN_INFORMATION_CLASS]]", "[[ZwQueryInformationToken]]", "[[ZwSetInformationToken]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_token_privileges"
---

## 공식 설명

> TOKEN_PRIVILEGES contains information about a set of privileges for an access token.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |

## 필드

- [[TOKEN_PRIVILEGES.PrivilegeCount|PrivilegeCount]] — 권한 수
- [[TOKEN_PRIVILEGES.Privileges|Privileges]] — 권한 배열

## 출처

- Microsoft Learn: [TOKEN_PRIVILEGES](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_token_privileges)
