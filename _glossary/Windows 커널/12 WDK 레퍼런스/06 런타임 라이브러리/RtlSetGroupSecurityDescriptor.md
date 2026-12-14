---
title: "RtlSetGroupSecurityDescriptor"
ko: "보안 설명자 기본 그룹 설정"
kind: function
summary: "RtlSetGroupSecurityDescriptor 루틴은 절대 형식 보안 설명자의 기본 그룹 정보를 설정한다. 보안 설명자에 이미 있는 기본 그룹 정보를 대체한다."
defined_in: "ntifs.h · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode)"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlsetgroupsecuritydescriptor"
---

## 공식 설명

> The RtlSetGroupSecurityDescriptor routine sets the primary group information of an absolute-format security descriptor. It replaces any primary group information that is already present in the security descriptor.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode) |
| 최소 지원 | Windows Server 2003 SP1 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SecurityDescriptor` | in, out | Pointer to the SECURITY_DESCRIPTOR structure whose primary group is to be set. |  |
| `Group` | in, optional | Pointer to a security identifier (SID) structure for the security descriptor's new primary owner. |  |
| `GroupDefaulted` | in, optional | Set this Boolean variable to TRUE if the primary group information is derived from a default mechanism. |  |

## 반환값

RtlSetGroupSecurityDescriptor returns STATUS_SUCCESS if the primary group was successfully set or reset.

## 출처

- Microsoft Learn: [RtlSetGroupSecurityDescriptor](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlsetgroupsecuritydescriptor)
