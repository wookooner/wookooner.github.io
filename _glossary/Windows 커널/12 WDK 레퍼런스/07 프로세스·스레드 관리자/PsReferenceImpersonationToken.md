---
title: "PsReferenceImpersonationToken"
ko: "가장 토큰 참조"
kind: function
summary: "PsReferenceImpersonationToken 함수에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Process Manager]]"
related: ["[[ObDereferenceObject]]", "[[PsDereferenceImpersonationToken]]", "[[PsImpersonateClient]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psreferenceimpersonationtoken"
---

## 공식 설명

> Learn more about the PsReferenceImpersonationToken function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Thread` | in, out | Address of the thread whose impersonation token's reference count is to be incremented. |  |
| `CopyOnOpen` | out | Pointer to a caller-allocated Boolean variable. |  |
| `EffectiveOnly` | out | Pointer to a caller-allocated Boolean variable. |  |
| `ImpersonationLevel` | out | Pointer to a caller-allocated SECURITY_IMPERSONATION_LEVEL variable. |  |

## 반환값

PsReferenceImpersonationToken returns a pointer to the impersonation token for the given thread.

## 출처

- Microsoft Learn: [PsReferenceImpersonationToken](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psreferenceimpersonationtoken)
