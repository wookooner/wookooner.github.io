---
title: "TOKEN_INFORMATION_CLASS"
ko: "토큰 정보 클래스"
kind: type
summary: "TOKEN_INFORMATION_CLASS 열거형에 대해 설명한다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Security Reference Monitor]]"
related: ["[[ACL]]", "[[SID]]", "[[SeFilterToken]]", "[[SeQueryInformationToken]]", "[[SeTokenIsRestricted]]", "[[TOKEN_DEFAULT_DACL]]", "[[TOKEN_GROUPS]]", "[[TOKEN_ORIGIN]]", "[[TOKEN_OWNER]]", "[[TOKEN_PRIMARY_GROUP]]", "[[TOKEN_PRIVILEGES]]", "[[TOKEN_SOURCE]]", "[[TOKEN_STATISTICS]]", "[[TOKEN_TYPE]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ne-ntifs-_token_information_class"
---

## 공식 설명

> Learn more about the TOKEN_INFORMATION_CLASS enumeration.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |

## 값

- [[TOKEN_INFORMATION_CLASS.TokenUser|TokenUser]] — 토큰 사용자 계정
- [[TOKEN_INFORMATION_CLASS.TokenGroups|TokenGroups]] — 토큰 그룹 계정
- [[TOKEN_INFORMATION_CLASS.TokenPrivileges|TokenPrivileges]] — 토큰 권한
- [[TOKEN_INFORMATION_CLASS.TokenOwner|TokenOwner]] — 토큰 기본 소유자
- [[TOKEN_INFORMATION_CLASS.TokenPrimaryGroup|TokenPrimaryGroup]] — 토큰 기본 주 그룹
- [[TOKEN_INFORMATION_CLASS.TokenDefaultDacl|TokenDefaultDacl]] — 토큰 기본 DACL
- [[TOKEN_INFORMATION_CLASS.TokenSource|TokenSource]] — 토큰 원본
- [[TOKEN_INFORMATION_CLASS.TokenType|TokenType]] — 토큰 형식
- [[TOKEN_INFORMATION_CLASS.TokenImpersonationLevel|TokenImpersonationLevel]] — 토큰 가장 수준
- [[TOKEN_INFORMATION_CLASS.TokenStatistics|TokenStatistics]] — 토큰 통계
- [[TOKEN_INFORMATION_CLASS.TokenRestrictedSids|TokenRestrictedSids]] — 토큰 제한 SID 목록
- [[TOKEN_INFORMATION_CLASS.TokenSessionId|TokenSessionId]] — 토큰 세션 ID
- [[TOKEN_INFORMATION_CLASS.TokenGroupsAndPrivileges|TokenGroupsAndPrivileges]] — 토큰 그룹 및 권한
- [[TOKEN_INFORMATION_CLASS.TokenSessionReference|TokenSessionReference]] — 시스템 예약
- [[TOKEN_INFORMATION_CLASS.TokenSandBoxInert|TokenSandBoxInert]] — 토큰 SANDBOX_INERT 여부
- [[TOKEN_INFORMATION_CLASS.TokenAuditPolicy|TokenAuditPolicy]] — 시스템 예약
- [[TOKEN_INFORMATION_CLASS.TokenOrigin|TokenOrigin]] — 토큰 원점
- [[TOKEN_INFORMATION_CLASS.TokenElevationType|TokenElevationType]]
- [[TOKEN_INFORMATION_CLASS.TokenLinkedToken|TokenLinkedToken]] — 토큰 연결 토큰
- [[TOKEN_INFORMATION_CLASS.TokenElevation|TokenElevation]] — 토큰 권한 상승 여부
- [[TOKEN_INFORMATION_CLASS.TokenHasRestrictions|TokenHasRestrictions]] — 토큰 제한 여부
- [[TOKEN_INFORMATION_CLASS.TokenAccessInformation|TokenAccessInformation]] — 토큰 액세스 정보
- [[TOKEN_INFORMATION_CLASS.TokenVirtualizationAllowed|TokenVirtualizationAllowed]] — 토큰 가상화 허용 여부
- [[TOKEN_INFORMATION_CLASS.TokenVirtualizationEnabled|TokenVirtualizationEnabled]] — 토큰 가상화 사용 여부
- [[TOKEN_INFORMATION_CLASS.TokenIntegrityLevel|TokenIntegrityLevel]] — 토큰 무결성 수준
- [[TOKEN_INFORMATION_CLASS.TokenUIAccess|TokenUIAccess]] — 토큰 UIAccess 여부
- [[TOKEN_INFORMATION_CLASS.TokenMandatoryPolicy|TokenMandatoryPolicy]] — 토큰 필수 무결성 정책
- [[TOKEN_INFORMATION_CLASS.TokenLogonSid|TokenLogonSid]] — 토큰 로그온 SID
- [[TOKEN_INFORMATION_CLASS.TokenIsAppContainer|TokenIsAppContainer]] — 토큰 앱 컨테이너 여부
- [[TOKEN_INFORMATION_CLASS.TokenCapabilities|TokenCapabilities]] — 토큰 기능 목록
- [[TOKEN_INFORMATION_CLASS.TokenAppContainerSid|TokenAppContainerSid]] — 토큰 앱 컨테이너 SID
- [[TOKEN_INFORMATION_CLASS.TokenAppContainerNumber|TokenAppContainerNumber]] — 토큰 앱 컨테이너 번호
- [[TOKEN_INFORMATION_CLASS.TokenUserClaimAttributes|TokenUserClaimAttributes]] — 토큰 사용자 클레임 특성
- [[TOKEN_INFORMATION_CLASS.TokenDeviceClaimAttributes|TokenDeviceClaimAttributes]] — 토큰 장치 클레임 특성
- [[TOKEN_INFORMATION_CLASS.TokenRestrictedUserClaimAttributes|TokenRestrictedUserClaimAttributes]] — 시스템 예약
- [[TOKEN_INFORMATION_CLASS.TokenRestrictedDeviceClaimAttributes|TokenRestrictedDeviceClaimAttributes]] — 시스템 예약
- [[TOKEN_INFORMATION_CLASS.TokenDeviceGroups|TokenDeviceGroups]] — 토큰 장치 그룹
- [[TOKEN_INFORMATION_CLASS.TokenRestrictedDeviceGroups|TokenRestrictedDeviceGroups]] — 시스템 예약
- [[TOKEN_INFORMATION_CLASS.TokenSecurityAttributes|TokenSecurityAttributes]] — 시스템 예약
- [[TOKEN_INFORMATION_CLASS.TokenIsRestricted|TokenIsRestricted]] — 시스템 예약
- [[TOKEN_INFORMATION_CLASS.TokenProcessTrustLevel|TokenProcessTrustLevel]] — 시스템 예약
- [[TOKEN_INFORMATION_CLASS.TokenPrivateNameSpace|TokenPrivateNameSpace]] — 시스템 예약
- [[TOKEN_INFORMATION_CLASS.TokenSingletonAttributes|TokenSingletonAttributes]] — 시스템 예약
- [[TOKEN_INFORMATION_CLASS.TokenBnoIsolation|TokenBnoIsolation]] — 시스템 예약
- [[TOKEN_INFORMATION_CLASS.TokenChildProcessFlags|TokenChildProcessFlags]] — 시스템 예약
- [[TOKEN_INFORMATION_CLASS.TokenIsLessPrivilegedAppContainer|TokenIsLessPrivilegedAppContainer]] — 권한 낮은 앱 컨테이너 여부
- [[TOKEN_INFORMATION_CLASS.TokenIsSandboxed|TokenIsSandboxed]] — 샌드박스 여부
- [[TOKEN_INFORMATION_CLASS.TokenIsAppSilo|TokenIsAppSilo]] — 앱 사일로 여부
- [[TOKEN_INFORMATION_CLASS.TokenLoggingInformation|TokenLoggingInformation]] — 토큰 로깅 정보
- [[TOKEN_INFORMATION_CLASS.MaxTokenInfoClass|MaxTokenInfoClass]] — 열거형 최댓값

## 출처

- Microsoft Learn: [TOKEN_INFORMATION_CLASS](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ne-ntifs-_token_information_class)
