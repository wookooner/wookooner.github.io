---
title: "SE_EXPORTS"
ko: "SE_EXPORTS 구조체"
kind: struct
summary: "SE_EXPORTS 구조체에 대한 설명이다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Security Reference Monitor]]"
related: ["[[SID]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_se_exports"
---

## 공식 설명

> Learn more about the SE_EXPORTS structure.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |

## 필드

- [[SE_EXPORTS.SeCreateTokenPrivilege|SeCreateTokenPrivilege]] — 토큰 생성 권한
- [[SE_EXPORTS.SeAssignPrimaryTokenPrivilege|SeAssignPrimaryTokenPrivilege]] — 주 토큰 할당 권한
- [[SE_EXPORTS.SeLockMemoryPrivilege|SeLockMemoryPrivilege]] — 메모리 잠금 권한
- [[SE_EXPORTS.SeIncreaseQuotaPrivilege|SeIncreaseQuotaPrivilege]] — 할당량 증가 권한
- [[SE_EXPORTS.SeUnsolicitedInputPrivilege|SeUnsolicitedInputPrivilege]] — 요청 없는 입력 읽기 권한
- [[SE_EXPORTS.SeTcbPrivilege|SeTcbPrivilege]] — TCB 권한
- [[SE_EXPORTS.SeSecurityPrivilege|SeSecurityPrivilege]] — 보안 권한
- [[SE_EXPORTS.SeTakeOwnershipPrivilege|SeTakeOwnershipPrivilege]] — 소유권 가져오기 권한
- [[SE_EXPORTS.SeLoadDriverPrivilege|SeLoadDriverPrivilege]] — 드라이버 로드 권한
- [[SE_EXPORTS.SeCreatePagefilePrivilege|SeCreatePagefilePrivilege]] — 페이지 파일 생성 권한
- [[SE_EXPORTS.SeIncreaseBasePriorityPrivilege|SeIncreaseBasePriorityPrivilege]] — 기본 우선순위 증가 권한
- [[SE_EXPORTS.SeSystemProfilePrivilege|SeSystemProfilePrivilege]] — 시스템 프로파일 권한
- [[SE_EXPORTS.SeSystemtimePrivilege|SeSystemtimePrivilege]] — 시스템 시간 변경 권한
- [[SE_EXPORTS.SeProfileSingleProcessPrivilege|SeProfileSingleProcessPrivilege]] — 단일 프로세스 프로파일 권한
- [[SE_EXPORTS.SeCreatePermanentPrivilege|SeCreatePermanentPrivilege]] — 영구 객체 생성 권한
- [[SE_EXPORTS.SeBackupPrivilege|SeBackupPrivilege]] — 백업 권한
- [[SE_EXPORTS.SeRestorePrivilege|SeRestorePrivilege]] — 복원 권한
- [[SE_EXPORTS.SeShutdownPrivilege|SeShutdownPrivilege]] — 시스템 종료 권한
- [[SE_EXPORTS.SeDebugPrivilege|SeDebugPrivilege]] — 디버그 권한
- [[SE_EXPORTS.SeAuditPrivilege|SeAuditPrivilege]] — 감사 권한
- [[SE_EXPORTS.SeSystemEnvironmentPrivilege|SeSystemEnvironmentPrivilege]] — 시스템 환경 권한
- [[SE_EXPORTS.SeChangeNotifyPrivilege|SeChangeNotifyPrivilege]] — 변경 알림 권한
- [[SE_EXPORTS.SeRemoteShutdownPrivilege|SeRemoteShutdownPrivilege]] — 원격 종료 권한
- [[SE_EXPORTS.SeNullSid|SeNullSid]] — Null SID
- [[SE_EXPORTS.SeWorldSid|SeWorldSid]] — Everyone SID
- [[SE_EXPORTS.SeLocalSid|SeLocalSid]] — 로컬 SID
- [[SE_EXPORTS.SeCreatorOwnerSid|SeCreatorOwnerSid]] — 생성자 소유자 SID
- [[SE_EXPORTS.SeCreatorGroupSid|SeCreatorGroupSid]] — 생성자 그룹 SID
- [[SE_EXPORTS.SeNtAuthoritySid|SeNtAuthoritySid]] — NT 권한 SID
- [[SE_EXPORTS.SeDialupSid|SeDialupSid]] — 다이얼업 계정 SID
- [[SE_EXPORTS.SeNetworkSid|SeNetworkSid]] — 네트워크 계정 SID
- [[SE_EXPORTS.SeBatchSid|SeBatchSid]] — 배치 프로세스 SID
- [[SE_EXPORTS.SeInteractiveSid|SeInteractiveSid]] — 대화형 계정 SID
- [[SE_EXPORTS.SeLocalSystemSid|SeLocalSystemSid]] — LocalSystem SID
- [[SE_EXPORTS.SeAliasAdminsSid|SeAliasAdminsSid]] — 관리자 계정 SID
- [[SE_EXPORTS.SeAliasUsersSid|SeAliasUsersSid]] — 기본 제공 사용자 SID
- [[SE_EXPORTS.SeAliasGuestsSid|SeAliasGuestsSid]] — 게스트 계정 SID
- [[SE_EXPORTS.SeAliasPowerUsersSid|SeAliasPowerUsersSid]] — Power Users 그룹 SID
- [[SE_EXPORTS.SeAliasAccountOpsSid|SeAliasAccountOpsSid]] — 계정 운영자 SID
- [[SE_EXPORTS.SeAliasSystemOpsSid|SeAliasSystemOpsSid]] — 시스템 운영자 SID
- [[SE_EXPORTS.SeAliasPrintOpsSid|SeAliasPrintOpsSid]] — 인쇄 운영자 SID
- [[SE_EXPORTS.SeAliasBackupOpsSid|SeAliasBackupOpsSid]] — 백업 운영자 SID
- [[SE_EXPORTS.SeAuthenticatedUsersSid|SeAuthenticatedUsersSid]] — 인증된 사용자 SID
- [[SE_EXPORTS.SeRestrictedSid|SeRestrictedSid]] — 제한된 코드 SID
- [[SE_EXPORTS.SeAnonymousLogonSid|SeAnonymousLogonSid]] — 익명 계정 SID
- [[SE_EXPORTS.SeUndockPrivilege|SeUndockPrivilege]] — 도킹 해제 권한
- [[SE_EXPORTS.SeSyncAgentPrivilege|SeSyncAgentPrivilege]] — 동기화 에이전트 권한
- [[SE_EXPORTS.SeEnableDelegationPrivilege|SeEnableDelegationPrivilege]] — 위임 사용 권한
- [[SE_EXPORTS.SeLocalServiceSid|SeLocalServiceSid]] — LocalService SID
- [[SE_EXPORTS.SeNetworkServiceSid|SeNetworkServiceSid]] — NetworkService SID
- [[SE_EXPORTS.SeManageVolumePrivilege|SeManageVolumePrivilege]] — 볼륨 관리 권한
- [[SE_EXPORTS.SeImpersonatePrivilege|SeImpersonatePrivilege]] — 가장 권한
- [[SE_EXPORTS.SeCreateGlobalPrivilege|SeCreateGlobalPrivilege]] — 전역 객체 생성 권한
- [[SE_EXPORTS.SeTrustedCredManAccessPrivilege|SeTrustedCredManAccessPrivilege]] — 신뢰된 자격 증명 관리자 접근 권한
- [[SE_EXPORTS.SeRelabelPrivilege|SeRelabelPrivilege]] — 레이블 변경 권한
- [[SE_EXPORTS.SeIncreaseWorkingSetPrivilege|SeIncreaseWorkingSetPrivilege]] — 작업 집합 증가 권한
- [[SE_EXPORTS.SeTimeZonePrivilege|SeTimeZonePrivilege]] — 표준 시간대 권한
- [[SE_EXPORTS.SeCreateSymbolicLinkPrivilege|SeCreateSymbolicLinkPrivilege]] — IUSR SID
- [[SE_EXPORTS.SeIUserSid|SeIUserSid]] — 신뢰할 수 없는 무결성 SID
- [[SE_EXPORTS.SeUntrustedMandatorySid|SeUntrustedMandatorySid]] — 신뢰할 수 없는 무결성 SID
- [[SE_EXPORTS.SeLowMandatorySid|SeLowMandatorySid]] — 낮은 무결성 SID
- [[SE_EXPORTS.SeMediumMandatorySid|SeMediumMandatorySid]] — 중간 무결성 SID
- [[SE_EXPORTS.SeHighMandatorySid|SeHighMandatorySid]] — 높은 무결성 SID
- [[SE_EXPORTS.SeSystemMandatorySid|SeSystemMandatorySid]] — 시스템 무결성 SID
- [[SE_EXPORTS.SeOwnerRightsSid|SeOwnerRightsSid]] — 소유자 권한 SID
- [[SE_EXPORTS.SeAllAppPackagesSid|SeAllAppPackagesSid]] — 모든 앱 패키지 SID
- [[SE_EXPORTS.SeUserModeDriversSid|SeUserModeDriversSid]] — 사용자 모드 드라이버 SID
- [[SE_EXPORTS.SeProcTrustWinTcbSid|SeProcTrustWinTcbSid]] — WinTcb 프로세스 신뢰 SID
- [[SE_EXPORTS.SeTrustedInstallerSid|SeTrustedInstallerSid]] — TrustedInstaller SID
- [[SE_EXPORTS.SeDelegateSessionUserImpersonatePrivilege|SeDelegateSessionUserImpersonatePrivilege]] — 세션 위임 가장 권한
- [[SE_EXPORTS.SeAppSiloSid|SeAppSiloSid]] — 앱 사일로 SID
- [[SE_EXPORTS.SeAppSiloVolumeRootMinimalCapabilitySid|SeAppSiloVolumeRootMinimalCapabilitySid]] — 앱 사일로 최소 기능 SID
- [[SE_EXPORTS.SeAppSiloProfilesRootMinimalCapabilitySid|SeAppSiloProfilesRootMinimalCapabilitySid]] — 앱 사일로 최소 기능 SID
- [[SE_EXPORTS.SeAppSiloPromptForAccessCapabilitySid|SeAppSiloPromptForAccessCapabilitySid]] — 앱 사일로 액세스 확인 기능 SID
- [[SE_EXPORTS.SeAppSiloAccessToPublisherDirectoryCapabilitySid|SeAppSiloAccessToPublisherDirectoryCapabilitySid]] — 앱 사일로 게시자 디렉터리 SID

## 출처

- Microsoft Learn: [SE_EXPORTS](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_se_exports)
