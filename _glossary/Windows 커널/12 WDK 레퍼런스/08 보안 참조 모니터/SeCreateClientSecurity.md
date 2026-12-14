---
title: "SeCreateClientSecurity"
ko: "클라이언트 보안 컨텍스트 생성"
kind: function
summary: "SeCreateClientSecurity 함수에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Security Reference Monitor]]"
related: ["[[SeDeleteClientSecurity]]", "[[SeImpersonateClientEx]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-secreateclientsecurity"
---

## 공식 설명

> Learn more about the SeCreateClientSecurity function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ClientThread` | in | Pointer to the thread of the client to be impersonated. |  |
| `ClientSecurityQos` | in | Pointer to a caller-allocated SECURITY_QUALITY_OF_SERVICE structure indicating what form of impersonation is to be performed. |  |
| `RemoteSession` |  |  |  |
| `ClientContext` | out | Pointer to a caller-allocated SECURITY_CLIENT_CONTEXT structure to be initialized. |  |

## 반환값

| Return code | Description | | ----------- | ----------- | | STATUS_SUCCESS | The security client context was successfully initialized. | | STATUS_BAD_IMPERSONATION_LEVEL | The client to be impersonated is currently impersonating a client of its own, and one of the following is true: (1) The…

## 출처

- Microsoft Learn: [SeCreateClientSecurity](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-secreateclientsecurity)
