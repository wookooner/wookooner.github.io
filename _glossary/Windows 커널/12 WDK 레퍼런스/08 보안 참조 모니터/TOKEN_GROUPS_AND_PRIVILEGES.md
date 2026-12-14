---
title: "TOKEN_GROUPS_AND_PRIVILEGES"
ko: "토큰 그룹 및 권한 정보"
kind: struct
summary: "TOKEN_GROUPS_AND_PRIVILEGES는 액세스 토큰에 있는 그룹 보안 식별자(SID)와 권한에 대한 정보를 담는다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Security Reference Monitor]]"
related: ["[[ACL]]", "[[SID]]", "[[SID_AND_ATTRIBUTES]]", "[[SeFilterToken]]", "[[SeQueryInformationToken]]", "[[SeTokenIsRestricted]]", "[[TOKEN_DEFAULT_DACL]]", "[[TOKEN_INFORMATION_CLASS]]", "[[TOKEN_OWNER]]", "[[TOKEN_PRIMARY_GROUP]]", "[[TOKEN_PRIVILEGES]]", "[[TOKEN_SOURCE]]", "[[TOKEN_STATISTICS]]", "[[TOKEN_TYPE]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_token_groups_and_privileges"
---

## 공식 설명

> TOKEN_GROUPS_AND_PRIVILEGES contains information about the group security identifiers (SIDs) and privileges in an access token.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |

## 필드

- [[TOKEN_GROUPS_AND_PRIVILEGES.SidCount|SidCount]] — SID 수
- [[TOKEN_GROUPS_AND_PRIVILEGES.SidLength|SidLength]] — SID 길이
- [[TOKEN_GROUPS_AND_PRIVILEGES.Sids|Sids]] — SID 배열 포인터
- [[TOKEN_GROUPS_AND_PRIVILEGES.RestrictedSidCount|RestrictedSidCount]] — 제한 SID 수
- [[TOKEN_GROUPS_AND_PRIVILEGES.RestrictedSidLength|RestrictedSidLength]] — 제한 SID 길이
- [[TOKEN_GROUPS_AND_PRIVILEGES.RestrictedSids|RestrictedSids]] — 제한 SID 배열 포인터
- [[TOKEN_GROUPS_AND_PRIVILEGES.PrivilegeCount|PrivilegeCount]] — 권한 수
- [[TOKEN_GROUPS_AND_PRIVILEGES.PrivilegeLength|PrivilegeLength]] — 권한 길이
- [[TOKEN_GROUPS_AND_PRIVILEGES.Privileges|Privileges]] — 권한 배열 포인터
- [[TOKEN_GROUPS_AND_PRIVILEGES.AuthenticationId|AuthenticationId]] — 인증 ID

## 출처

- Microsoft Learn: [TOKEN_GROUPS_AND_PRIVILEGES](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_token_groups_and_privileges)
