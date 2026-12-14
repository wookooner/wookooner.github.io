---
title: "TOKEN_DEFAULT_DACL"
ko: "토큰 기본 DACL"
kind: struct
summary: "TOKEN_DEFAULT_DACL 구조체는 임의 액세스 제어 목록(DACL)을 지정한다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Security Reference Monitor]]"
related: ["[[ACL]]", "[[SeQueryInformationToken]]", "[[ZwQueryInformationToken]]", "[[ZwSetInformationToken]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_token_default_dacl"
---

## 공식 설명

> The TOKEN_DEFAULT_DACL structure specifies a discretionary access-control list (DACL).

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |

## 필드

- [[TOKEN_DEFAULT_DACL.DefaultDacl|DefaultDacl]] — 기본 DACL 포인터

## 출처

- Microsoft Learn: [TOKEN_DEFAULT_DACL](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_token_default_dacl)
