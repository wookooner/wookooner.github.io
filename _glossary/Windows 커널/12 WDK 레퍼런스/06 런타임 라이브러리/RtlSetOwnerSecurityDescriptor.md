---
title: "RtlSetOwnerSecurityDescriptor"
ko: "보안 설명자 소유자 설정"
kind: function
summary: "RtlSetOwnerSecurityDescriptor 루틴은 절대 형식 보안 설명자의 소유자 정보를 설정한다. 보안 설명자에 이미 있는 소유자 정보를 대체한다."
defined_in: "ntifs.h · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode)"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlsetownersecuritydescriptor"
---

## 공식 설명

> The RtlSetOwnerSecurityDescriptor routine sets the owner information of an absolute-format security descriptor. It replaces any owner information that is already present in the security descriptor.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode) |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SecurityDescriptor` | in, out | Pointer to the SECURITY_DESCRIPTOR structure whose owner is to be set. |  |
| `Owner` | in, optional | Pointer to a security identifier (SID) structure for the security descriptor's new primary owner. |  |
| `OwnerDefaulted` | in, optional | Set to TRUE if the owner information is derived from a default mechanism. |  |

## 반환값

RtlSetOwnerSecurityDescriptor can return one of the following status codes: Return code Description STATUS_SUCCESS The owner was successfully set or reset.

## 출처

- Microsoft Learn: [RtlSetOwnerSecurityDescriptor](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlsetownersecuritydescriptor)
