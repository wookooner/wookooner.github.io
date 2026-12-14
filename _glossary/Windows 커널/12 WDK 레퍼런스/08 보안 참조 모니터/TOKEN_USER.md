---
title: "TOKEN_USER"
ko: "토큰 사용자"
kind: struct
summary: "TOKEN_USER는 액세스 토큰과 연결된 사용자를 식별한다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Security Reference Monitor]]"
related: ["[[SID]]", "[[SID_AND_ATTRIBUTES]]", "[[SeFilterToken]]", "[[SeQueryInformationToken]]", "[[TOKEN_GROUPS]]", "[[TOKEN_INFORMATION_CLASS]]", "[[ZwQueryInformationToken]]", "[[ZwSetInformationToken]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_token_user"
---

## 공식 설명

> TOKEN_USER identifies the user associated with an access token.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |

## 필드

- [[TOKEN_USER.User|User]] — 사용자

## 출처

- Microsoft Learn: [TOKEN_USER](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_token_user)
