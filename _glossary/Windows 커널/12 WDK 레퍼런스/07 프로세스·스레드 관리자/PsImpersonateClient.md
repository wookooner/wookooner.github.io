---
title: "PsImpersonateClient"
ko: "클라이언트 가장"
kind: function
summary: "PsImpersonateClient 루틴은 서버 스레드가 클라이언트를 가장하도록 한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psimpersonateclient"
---

## 공식 설명

> The PsImpersonateClient routine causes a server thread to impersonate a client.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Thread` | in, out | Pointer to the server thread that is to impersonate the client. |  |
| `Token` | in | Pointer to the token to be assigned as the impersonation token. |  |
| `CopyOnOpen` | in | Specifies whether the token can be opened directly. |  |
| `EffectiveOnly` | in | Set to FALSE to allow the server to enable groups and privileges that are currently disabled in the client security context, TRUE otherwise. |  |
| `ImpersonationLevel` | in | A SECURITY_IMPERSONATION_LEVEL value that specifies the impersonation level at which the server is to access the token. |  |

## 반환값

PsImpersonateClient returns STATUS_SUCCESS or an appropriate NTSTATUS value, such as the following: Return code Description STATUS_ACCESS_DENIED It was not possible to impersonate a client because of job restrictions.

## 출처

- Microsoft Learn: [PsImpersonateClient](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psimpersonateclient)
