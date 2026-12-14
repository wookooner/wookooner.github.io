---
title: "RtlGetOwnerSecurityDescriptor"
ko: "보안 설명자의 소유자 반환"
kind: function
summary: "RtlGetOwnerSecurityDescriptor 루틴은 주어진 보안 설명자의 소유자 정보를 반환한다."
defined_in: "ntifs.h · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode)"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlgetownersecuritydescriptor"
---

## 공식 설명

> The RtlGetOwnerSecurityDescriptor routine returns the owner information for a given security descriptor.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode) |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SecurityDescriptor` | in | Pointer to the security descriptor. |  |
| `Owner` | out | Pointer to an address to receive a pointer to the owner security identifier (SID). |  |
| `OwnerDefaulted` | out | Pointer to a Boolean variable that receives TRUE if the owner information is derived from a default mechanism, rather than by the original provider of the security descriptor explicitly, FALSE otherwise. |  |

## 반환값

RtlGetOwnerSecurityDescriptor returns STATUS_SUCCESS or an appropriate NTSTATUS value such as one of the following: Return code Description STATUS_UNKNOWN_REVISION The security descriptor's revision level is not known or is not supported.

## 출처

- Microsoft Learn: [RtlGetOwnerSecurityDescriptor](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlgetownersecuritydescriptor)
