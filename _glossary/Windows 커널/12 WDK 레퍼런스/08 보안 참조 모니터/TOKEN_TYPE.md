---
title: "TOKEN_TYPE"
ko: "토큰 유형"
kind: type
summary: "TOKEN_TYPE 열거형은 기본 토큰과 가장(impersonation) 토큰을 구분하는 값을 포함한다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Security Reference Monitor]]"
related: ["[[SeQueryInformationToken]]", "[[TOKEN_INFORMATION_CLASS]]", "[[TOKEN_STATISTICS]]", "[[ZwQueryInformationToken]]", "[[ZwSetInformationToken]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ne-ntifs-_token_type"
---

## 공식 설명

> The TOKEN_TYPE enumeration type contains values that differentiate between a primary token and an impersonation token.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |

## 값

- [[TOKEN_TYPE.TokenPrimary|TokenPrimary]] — 주 토큰
- [[TOKEN_TYPE.TokenImpersonation|TokenImpersonation]] — 가장 토큰

## 출처

- Microsoft Learn: [TOKEN_TYPE](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ne-ntifs-_token_type)
