---
title: "SeFilterToken"
ko: "토큰 필터링"
kind: function
summary: "SeFilterToken 함수에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Security Reference Monitor]]"
related: ["[[ObDereferenceObject]]", "[[ObReferenceObjectByHandle]]", "[[SID]]", "[[SID_AND_ATTRIBUTES]]", "[[SeCreateClientSecurity]]", "[[SeImpersonateClientEx]]", "[[SeQueryInformationToken]]", "[[SeTokenIsRestricted]]", "[[TOKEN_GROUPS]]", "[[TOKEN_PRIVILEGES]]", "[[ACCESS_MASK]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-sefiltertoken"
---

## 공식 설명

> Learn more about the SeFilterToken function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ExistingToken` | in | Pointer to a primary or impersonation token. | [[ObReferenceObjectByHandle]], [[ACCESS_MASK]] |
| `Flags` | in | Specifies additional privilege options. |  |
| `SidsToDisable` | in, optional | Pointer to a TOKEN_GROUPS structure containing an array of SID_AND_ATTRIBUTES structures that specify the deny-only SIDs in the restricted token. | [[SeQueryInformationToken]] |
| `PrivilegesToDelete` | in, optional | Pointer to a TOKEN_PRIVILEGES structure containing an array of LUID_AND_ATTRIBUTES structures that specify the privileges to delete in the restricted token. | [[SeQueryInformationToken]] |
| `RestrictedSids` | in, optional | Pointer to a TOKEN_GROUPS structure containing an array of SID_AND_ATTRIBUTES structures that specify a list of restricting SIDs for the new token. |  |
| `FilteredToken` |  |  |  |

## 반환값

If one or more of the parameter values were invalid, SeFilterToken returns STATUS_INVALID_PARAMETER.

## 출처

- Microsoft Learn: [SeFilterToken](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-sefiltertoken)
