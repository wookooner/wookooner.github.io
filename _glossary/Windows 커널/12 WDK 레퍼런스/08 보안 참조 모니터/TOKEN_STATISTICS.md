---
title: "TOKEN_STATISTICS"
ko: "토큰 통계 정보"
kind: struct
summary: "TOKEN_STATISTICS는 액세스 토큰에 대한 정보를 담는다. 드라이버는 SeQueryInformationToken 또는 ZwQueryInformationToken을 호출하여 이 정보를 가져올 수 있다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Security Reference Monitor]]"
related: ["[[ACL]]", "[[SID]]", "[[SeQueryInformationToken]]", "[[TOKEN_INFORMATION_CLASS]]", "[[TOKEN_TYPE]]", "[[ZwQueryInformationToken]]", "[[ZwSetInformationToken]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_token_statistics"
---

## 공식 설명

> TOKEN_STATISTICS contains information about an access token. A driver can retrieve this information by calling SeQueryInformationToken or ZwQueryInformationToken.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |

## 필드

- [[TOKEN_STATISTICS.TokenId|TokenId]] — 토큰 ID
- [[TOKEN_STATISTICS.AuthenticationId|AuthenticationId]] — 인증 ID
- [[TOKEN_STATISTICS.ExpirationTime|ExpirationTime]] — 만료 시간
- [[TOKEN_STATISTICS.TokenType|TokenType]] — 토큰 형식
- [[TOKEN_STATISTICS.ImpersonationLevel|ImpersonationLevel]] — 가장 수준
- [[TOKEN_STATISTICS.DynamicCharged|DynamicCharged]] — 동적 할당 메모리 양
- [[TOKEN_STATISTICS.DynamicAvailable|DynamicAvailable]] — 동적 사용 가능 메모리
- [[TOKEN_STATISTICS.GroupCount|GroupCount]] — 그룹 수
- [[TOKEN_STATISTICS.PrivilegeCount|PrivilegeCount]] — 권한 수
- [[TOKEN_STATISTICS.ModifiedId|ModifiedId]] — 수정 ID

## 출처

- Microsoft Learn: [TOKEN_STATISTICS](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_token_statistics)
