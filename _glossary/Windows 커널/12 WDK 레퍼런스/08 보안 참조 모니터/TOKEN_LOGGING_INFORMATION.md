---
title: "TOKEN_LOGGING_INFORMATION"
ko: "토큰 로깅 정보"
kind: struct
summary: "TOKEN_LOGGING_INFORMATION 구조체에 대한 설명이다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Security Reference Monitor]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-token_logging_information"
---

## 공식 설명

> Learn more about the TOKEN_LOGGING_INFORMATION structure.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| 최소 지원 | Windows XP |

## 필드

- [[TOKEN_LOGGING_INFORMATION.TokenType|TokenType]] — 토큰 형식
- [[TOKEN_LOGGING_INFORMATION.TokenElevation|TokenElevation]] — 토큰 권한 상승 수준
- [[TOKEN_LOGGING_INFORMATION.TokenElevationType|TokenElevationType]] — 토큰 권한 상승 형식
- [[TOKEN_LOGGING_INFORMATION.ImpersonationLevel|ImpersonationLevel]] — 가장 수준
- [[TOKEN_LOGGING_INFORMATION.IntegrityLevel|IntegrityLevel]] — 무결성 수준
- [[TOKEN_LOGGING_INFORMATION.User|User]] — 사용자
- [[TOKEN_LOGGING_INFORMATION.TrustLevelSid|TrustLevelSid]] — 신뢰 수준 SID
- [[TOKEN_LOGGING_INFORMATION.SessionId|SessionId]] — 세션 ID
- [[TOKEN_LOGGING_INFORMATION.AppContainerNumber|AppContainerNumber]] — 앱 컨테이너 번호
- [[TOKEN_LOGGING_INFORMATION.AuthenticationId|AuthenticationId]] — 인증 ID
- [[TOKEN_LOGGING_INFORMATION.GroupCount|GroupCount]] — 그룹 수
- [[TOKEN_LOGGING_INFORMATION.GroupsLength|GroupsLength]] — 그룹 배열 길이
- [[TOKEN_LOGGING_INFORMATION.Groups|Groups]] — 그룹 배열 포인터

## 출처

- Microsoft Learn: [TOKEN_LOGGING_INFORMATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-token_logging_information)
