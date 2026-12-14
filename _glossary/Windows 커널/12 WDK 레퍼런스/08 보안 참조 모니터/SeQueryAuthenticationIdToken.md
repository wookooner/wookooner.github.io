---
title: "SeQueryAuthenticationIdToken"
ko: "토큰의 인증 ID 조회"
kind: function
summary: "SeQueryAuthenticationIdToken 루틴은 액세스 토큰의 인증 ID를 가져온다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Security Reference Monitor]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-sequeryauthenticationidtoken"
---

## 공식 설명

> The SeQueryAuthenticationIdToken routine retrieves the authentication ID of an access token.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Token` | in | Pointer to an access token. |  |
| `AuthenticationId` | out | Authentication ID of the access token. |  |

## 반환값

Return code Description STATUS_SUCCESS The call to SeQueryAuthenticationIdToken succeeded.

## 출처

- Microsoft Learn: [SeQueryAuthenticationIdToken](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-sequeryauthenticationidtoken)
