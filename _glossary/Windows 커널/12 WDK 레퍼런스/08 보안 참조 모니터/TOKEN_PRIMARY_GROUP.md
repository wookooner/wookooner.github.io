---
title: "TOKEN_PRIMARY_GROUP"
ko: "토큰 기본 그룹"
kind: struct
summary: "TOKEN_PRIMARY_GROUP은 액세스 토큰의 그룹 보안 식별자(SID)를 지정한다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Security Reference Monitor]]"
related: ["[[SID]]", "[[SeQueryInformationToken]]", "[[TOKEN_INFORMATION_CLASS]]", "[[ZwQueryInformationToken]]", "[[ZwSetInformationToken]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_token_primary_group"
---

## 공식 설명

> TOKEN_PRIMARY_GROUP specifies a group security identifier (SID) for an access token.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |

## 필드

- [[TOKEN_PRIMARY_GROUP.PrimaryGroup|PrimaryGroup]] — 주 그룹 SID 포인터

## 출처

- Microsoft Learn: [TOKEN_PRIMARY_GROUP](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_token_primary_group)
