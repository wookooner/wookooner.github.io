---
title: "TOKEN_ACCESS_INFORMATION"
ko: "토큰 액세스 정보"
kind: struct
summary: "TOKEN_ACCESS_INFORMATION 구조체에 대한 설명이다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Security Reference Monitor]]"
related: ["[[SeAccessCheckFromState]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-token_access_information"
---

## 공식 설명

> Learn more about the TOKEN_ACCESS_INFORMATION structure.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| 최소 지원 | Windows 2000 |

## 필드

- [[TOKEN_ACCESS_INFORMATION.SidHash|SidHash]] — SID 해시
- [[TOKEN_ACCESS_INFORMATION.RestrictedSidHash|RestrictedSidHash]] — 제한 SID 해시
- [[TOKEN_ACCESS_INFORMATION.Privileges|Privileges]] — 권한 정보
- [[TOKEN_ACCESS_INFORMATION.AuthenticationId|AuthenticationId]] — 인증 ID
- [[TOKEN_ACCESS_INFORMATION.TokenType|TokenType]] — 토큰 형식
- [[TOKEN_ACCESS_INFORMATION.ImpersonationLevel|ImpersonationLevel]] — 가장 수준
- [[TOKEN_ACCESS_INFORMATION.MandatoryPolicy|MandatoryPolicy]] — 필수 무결성 정책
- [[TOKEN_ACCESS_INFORMATION.Flags|Flags]] — 예약됨
- [[TOKEN_ACCESS_INFORMATION.AppContainerNumber|AppContainerNumber]] — 앱 컨테이너 번호
- [[TOKEN_ACCESS_INFORMATION.PackageSid|PackageSid]] — 패키지 SID
- [[TOKEN_ACCESS_INFORMATION.CapabilitiesHash|CapabilitiesHash]] — 기능 SID 해시
- [[TOKEN_ACCESS_INFORMATION.TrustLevelSid|TrustLevelSid]] — 신뢰 수준 SID
- [[TOKEN_ACCESS_INFORMATION.SecurityAttributes|SecurityAttributes]] — 예약됨

## 출처

- Microsoft Learn: [TOKEN_ACCESS_INFORMATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-token_access_information)
