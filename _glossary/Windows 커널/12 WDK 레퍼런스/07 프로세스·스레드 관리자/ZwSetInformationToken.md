---
title: "ZwSetInformationToken"
ko: "토큰 정보 설정"
kind: function
summary: "ZwSetInformationToken 루틴은 지정한 토큰의 정보를 수정한다. 호출 프로세스는 해당 정보를 설정하기 위한 적절한 액세스 권한을 가져야 한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Process Manager]]"
related: ["[[PsDereferenceImpersonationToken]]", "[[PsDereferencePrimaryToken]]", "[[SID]]", "[[SeQueryAuthenticationIdToken]]", "[[SeQuerySubjectContextToken]]", "[[SeTokenIsAdmin]]", "[[SeTokenIsRestricted]]", "[[TOKEN_DEFAULT_DACL]]", "[[TOKEN_GROUPS]]", "[[TOKEN_INFORMATION_CLASS]]", "[[TOKEN_OWNER]]", "[[TOKEN_PRIMARY_GROUP]]", "[[TOKEN_PRIVILEGES]]", "[[TOKEN_SOURCE]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwsetinformationtoken"
---

## 공식 설명

> The ZwSetInformationToken routine modifies information in a specified token. The calling process must have appropriate access rights to set the information.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 7 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `TokenHandle` | in | Handle for an access token in which information is to be modified. |  |
| `TokenInformationClass` | in | A value from the TOKEN_INFORMATION_CLASS enumerated type identifying the type of information to be modified. | [[TOKEN_INFORMATION_CLASS]] |
| `TokenInformation` | in | Pointer to a caller-supplied buffer containing the information to be modified in the token. | [[TOKEN_DEFAULT_DACL]], [[ACL]], [[TOKEN_OWNER]], [[SID]], [[TOKEN_PRIMARY_GROUP]], [[DACL]] |
| `TokenInformationLength` | in | Size, in bytes, of the structure passed in the TokenInformation buffer. | [[TOKEN_DEFAULT_DACL]], [[TOKEN_OWNER]], [[TOKEN_PRIMARY_GROUP]] |

## 반환값

ZwSetInformationToken returns STATUS_SUCCESS or an appropriate error status.

## 출처

- Microsoft Learn: [ZwSetInformationToken](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwsetinformationtoken)
