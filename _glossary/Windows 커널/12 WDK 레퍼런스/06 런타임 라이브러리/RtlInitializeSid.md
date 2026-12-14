---
title: "RtlInitializeSid"
ko: "SID 구조체 초기화"
kind: function
summary: "RtlInitializeSid 루틴은 보안 식별자(SID) 구조체를 초기화한다."
defined_in: "ntifs.h · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode)"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlinitializesid"
---

## 공식 설명

> The RtlInitializeSid routine initializes a security identifier (SID) structure.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode) |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Sid` | out | Pointer to a caller-allocated SID structure to be initialized. |  |
| `IdentifierAuthority` | in | Pointer to an SID_IDENTIFIER_AUTHORITY structure to set in the SID structure. |  |
| `SubAuthorityCount` | in | Number of subauthorities to set in the SID. |  |

## 반환값

RtlInitializeSid returns one of the following: Return code Description STATUS_SUCCESS The SID was successfully initialized.

## 출처

- Microsoft Learn: [RtlInitializeSid](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlinitializesid)
