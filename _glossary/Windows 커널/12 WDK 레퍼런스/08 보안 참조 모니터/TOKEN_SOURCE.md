---
title: "TOKEN_SOURCE"
ko: "토큰 소스"
kind: struct
summary: "TOKEN_SOURCE는 액세스 토큰의 소스를 식별한다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Security Reference Monitor]]"
related: ["[[SeQueryInformationToken]]", "[[TOKEN_INFORMATION_CLASS]]", "[[ZwQueryInformationToken]]", "[[ZwSetInformationToken]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_token_source"
---

## 공식 설명

> TOKEN_SOURCE identifies the source of an access token.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |

## 필드

- [[TOKEN_SOURCE.SourceName|SourceName]] — 원본 이름
- [[TOKEN_SOURCE.SourceIdentifier|SourceIdentifier]] — 원본 식별자

## 출처

- Microsoft Learn: [TOKEN_SOURCE](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_token_source)
