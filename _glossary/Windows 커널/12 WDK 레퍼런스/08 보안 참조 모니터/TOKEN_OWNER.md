---
title: "TOKEN_OWNER"
ko: "토큰 기본 소유자"
kind: struct
summary: "TOKEN_OWNER는 새로 생성되는 객체에 적용될 기본 소유자 보안 식별자(SID)를 담는다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Security Reference Monitor]]"
related: ["[[SID]]", "[[SeQueryInformationToken]]", "[[TOKEN_INFORMATION_CLASS]]", "[[ZwQueryInformationToken]]", "[[ZwSetInformationToken]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_token_owner"
---

## 공식 설명

> TOKEN_OWNER contains the default owner security identifier (SID) that will be applied to newly created objects.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |

## 필드

- [[TOKEN_OWNER.Owner|Owner]] — 기본 소유자 SID 포인터

## 출처

- Microsoft Learn: [TOKEN_OWNER](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_token_owner)
