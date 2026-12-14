---
title: "SeQueryInformationToken"
ko: "액세스 토큰 정보 조회"
kind: function
summary: "SeQueryInformationToken 루틴은 액세스 토큰에 대해 지정한 유형의 정보를 가져온다. 호출 프로세스는 해당 정보를 얻기 위한 적절한 액세스 권한을 가져야 한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Security Reference Monitor]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-sequeryinformationtoken"
---

## 공식 설명

> The SeQueryInformationToken routine retrieves a specified type of information about an access token. The calling process must have appropriate access rights to obtain the information.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Token` | in | A pointer to an access token from which information is to be retrieved. |  |
| `TokenInformationClass` | in | A value from the TOKEN_INFORMATION_CLASS enumerated type that identifies the type of information to be retrieved. |  |
| `TokenInformation` | out | If STATUS_SUCCESS is returned, TokenInformation receives a pointer to a location that contains the address of a buffer that holds the requested information. |  |

## 반환값

Return code Description STATUS_SUCCESS The call to SeQueryInformationToken succeeded.

## 출처

- Microsoft Learn: [SeQueryInformationToken](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-sequeryinformationtoken)
