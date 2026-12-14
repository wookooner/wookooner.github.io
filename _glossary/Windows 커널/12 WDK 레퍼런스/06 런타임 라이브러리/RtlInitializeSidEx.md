---
title: "RtlInitializeSidEx"
ko: "사전 할당 SID 초기화"
kind: function
summary: "RtlInitializeSidEx 루틴은 미리 할당된 보안 식별자(SID) 구조체를 초기화한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlinitializesidex"
---

## 공식 설명

> The RtlInitializeSidEx routine initializes a pre-allocated security identifier (SID) structure.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 10 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Sid` | out | Pointer to a caller-allocated SID structure to be initialized. |  |
| `IdentifierAuthority` | in | Pointer to an SID_IDENTIFIER_AUTHORITY structure to set in the SID structure. |  |
| `SubAuthorityCount` | in | Number of sub-authorities to set in the SID. |  |

## 반환값

RtlInitializeSid returns one of the following: Return code Description STATUS_SUCCESS The SID was successfully initialized.

## 출처

- Microsoft Learn: [RtlInitializeSidEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlinitializesidex)
