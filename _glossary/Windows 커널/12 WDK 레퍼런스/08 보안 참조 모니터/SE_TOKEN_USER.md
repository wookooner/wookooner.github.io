---
title: "SE_TOKEN_USER"
ko: "최대 크기 토큰 사용자 SID"
kind: struct
aliases: ["PSE_TOKEN_USER"]
summary: "SE_TOKEN_USER 구조체는 TokenUser 정보 클래스로 SeQueryInformationToken, GetTokenInformation 또는 ZwQueryInformationToken이 반환할 수 있는 유효한 최대 크기의 사용자 SID를 담는다. 이 구조체는 스택 할당에 적합하다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Security Reference Monitor]]"
related: ["[[SID]]", "[[SID_AND_ATTRIBUTES]]", "[[TOKEN_USER]]", "[[SeQueryInformationToken]]", "[[ZwQueryInformationToken]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_se_token_user"
---

## 공식 설명

> The SE_TOKEN_USER structure holds the maximum-sized valid user SID that can be returned by SeQueryInformationToken, GetTokenInformation, or ZwQueryInformationToken with the TokenUser information class. This structure is suitable for stack allocation.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |

## 필드

- [[SE_TOKEN_USER.DUMMYUNIONNAME|DUMMYUNIONNAME]]
- [[SE_TOKEN_USER.DUMMYUNIONNAME.TokenUser|DUMMYUNIONNAME.TokenUser]] — 토큰 사용자
- [[SE_TOKEN_USER.DUMMYUNIONNAME.User|DUMMYUNIONNAME.User]] — 사용자
- [[SE_TOKEN_USER.DUMMYUNIONNAME2|DUMMYUNIONNAME2]]
- [[SE_TOKEN_USER.DUMMYUNIONNAME2.Sid|DUMMYUNIONNAME2.Sid]] — SID 구조체
- [[SE_TOKEN_USER.DUMMYUNIONNAME2.Buffer|DUMMYUNIONNAME2.Buffer]] — SID 버퍼

## 출처

- Microsoft Learn: [SE_TOKEN_USER](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_se_token_user)
