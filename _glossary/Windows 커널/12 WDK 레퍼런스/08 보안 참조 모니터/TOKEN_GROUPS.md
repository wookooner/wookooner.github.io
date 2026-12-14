---
title: "TOKEN_GROUPS"
ko: "토큰 그룹 정보"
kind: struct
summary: "TOKEN_GROUPS는 액세스 토큰에 있는 그룹 보안 식별자(SID)에 대한 정보를 담는다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Security Reference Monitor]]"
related: ["[[SID]]", "[[SID_AND_ATTRIBUTES]]", "[[SeFilterToken]]", "[[SeQueryInformationToken]]", "[[ZwQueryInformationToken]]", "[[ZwSetInformationToken]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_token_groups"
---

## 공식 설명

> TOKEN_GROUPS contains information about the group security identifiers (SID) in an access token.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |

## 필드

- [[TOKEN_GROUPS.GroupCount|GroupCount]] — 그룹 수
- [[TOKEN_GROUPS.Groups[|Groups[]] — 그룹 배열
- [[TOKEN_GROUPS.Groups[ANYSIZE_ARRAY]|Groups[ANYSIZE_ARRAY]]] — 그룹 배열

## 출처

- Microsoft Learn: [TOKEN_GROUPS](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_token_groups)
