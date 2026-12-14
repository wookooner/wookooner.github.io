---
title: "ZwQueryInformationToken"
ko: "액세스 토큰 정보 조회"
kind: function
summary: "ZwQueryInformationToken 루틴은 액세스 토큰에 대해 지정한 유형의 정보를 가져온다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Process Manager]]"
related: ["[[ACL]]", "[[SID]]", "[[SID_AND_ATTRIBUTES]]", "[[SeQueryInformationToken]]", "[[TOKEN_DEFAULT_DACL]]", "[[TOKEN_GROUPS]]", "[[TOKEN_INFORMATION_CLASS]]", "[[TOKEN_OWNER]]", "[[TOKEN_PRIMARY_GROUP]]", "[[TOKEN_PRIVILEGES]]", "[[TOKEN_SOURCE]]", "[[TOKEN_STATISTICS]]", "[[TOKEN_TYPE]]", "[[TOKEN_USER]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwqueryinformationtoken"
---

## 공식 설명

> The ZwQueryInformationToken routine retrieves a specified type of information about an access token.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `TokenHandle` | in | Handle for an access token from which information is to be retrieved. |  |
| `TokenInformationClass` | in | A value from the TOKEN_INFORMATION_CLASS enumerated type identifying the type of information to be retrieved. | [[TOKEN_INFORMATION_CLASS]] |
| `TokenInformation` | out | Pointer to a caller-allocated buffer that receives the requested information about the token. | [[TOKEN_DEFAULT_DACL]], [[ACL]], [[TOKEN_GROUPS]], [[TOKEN_OWNER]], [[SID]], [[TOKEN_PRIMARY_GROUP]], [[TOKEN_PRIVILEGES]], [[TOKEN_SOURCE]], [[TOKEN_STATISTICS]], [[TOKEN_TYPE]], [[TOKEN_USER]], [[DACL]] |
| `TokenInformationLength` | in | Length, in bytes, of the caller-allocated TokenInformation buffer. |  |
| `ReturnLength` | out | Pointer to a caller-allocated variable that receives the actual length, in bytes, of the information returned in the TokenInformation buffer. |  |

## 반환값

ZwQueryInformationToken returns STATUS_SUCCESS or an appropriate error status.

## 출처

- Microsoft Learn: [ZwQueryInformationToken](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwqueryinformationtoken)
