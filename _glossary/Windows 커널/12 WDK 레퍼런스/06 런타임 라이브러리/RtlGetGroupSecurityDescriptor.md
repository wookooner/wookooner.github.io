---
title: "RtlGetGroupSecurityDescriptor"
ko: "보안 설명자의 기본 그룹 반환"
kind: function
summary: "RtlGetGroupSecurityDescriptor 루틴은 주어진 보안 설명자의 기본 그룹 정보를 반환한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlgetgroupsecuritydescriptor"
---

## 공식 설명

> The RtlGetGroupSecurityDescriptor routine returns the primary group information for a given security descriptor.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows Server 2003 SP1 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SecurityDescriptor` | in | Pointer to the security descriptor whose primary group information is to be returned. |  |
| `Group` | out | Pointer to a variable that receives a pointer to the security identifier (SID) for the primary group. |  |
| `GroupDefaulted` | out | Pointer to a Boolean variable that receives the value of the SE_GROUP_DEFAULTED flag in the security descriptor's SECURITY_DESCRIPTOR_CONTROL structure. |  |

## 반환값

RtlGetGroupSecurityDescriptor returns STATUS_SUCCESS or an appropriate NTSTATUS value such as the following: Return code Description STATUS_UNKNOWN_REVISION The security descriptor's revision level is not known or is not supported.

## 출처

- Microsoft Learn: [RtlGetGroupSecurityDescriptor](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlgetgroupsecuritydescriptor)
