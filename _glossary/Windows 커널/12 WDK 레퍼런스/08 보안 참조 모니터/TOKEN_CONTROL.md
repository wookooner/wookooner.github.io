---
title: "TOKEN_CONTROL"
ko: "토큰 제어 정보"
kind: struct
summary: "TOKEN_CONTROL 구조체는 액세스 토큰을 식별하는 정보를 담는다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Security Reference Monitor]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_token_control"
---

## 공식 설명

> The TOKEN_CONTROL structure contains information that identifies an access token.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |

## 필드

- [[TOKEN_CONTROL.TokenId|TokenId]] — 토큰 ID
- [[TOKEN_CONTROL.AuthenticationId|AuthenticationId]] — 인증 ID
- [[TOKEN_CONTROL.ModifiedId|ModifiedId]] — 수정 ID
- [[TOKEN_CONTROL.TokenSource|TokenSource]] — 토큰 원본

## 출처

- Microsoft Learn: [TOKEN_CONTROL](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_token_control)
