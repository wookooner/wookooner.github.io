---
title: "RtlGetDaclSecurityDescriptor"
ko: "보안 설명자의 DACL 반환"
kind: function
summary: "RtlGetDaclSecurityDescriptor 루틴은 보안 설명자의 임의 ACL(DACL)에 대한 포인터를 반환한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlgetdaclsecuritydescriptor"
---

## 공식 설명

> The RtlGetDaclSecurityDescriptor routine returns a pointer to the discretionary ACL (DACL) for a security descriptor.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows Server 2003 SP1 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SecurityDescriptor` | in | Pointer to the SECURITY_DESCRIPTOR whose DACL is to be returned. |  |
| `DaclPresent` | out | Pointer to a Boolean variable that indicates the presence of a DACL in the specified security descriptor. |  |
| `Dacl` | out | Pointer to a variable that receives the address of the DACL for the security descriptor. |  |
| `DaclDefaulted` | out | Pointer to a Boolean variable that receives the value of the SE_DACL_DEFAULTED flag in the security descriptor's SECURITY_DESCRIPTOR_CONTROL structure. |  |

## 반환값

RtlGetDaclSecurityDescriptor returns STATUS_SUCCESS or an appropriate NTSTATUS value such as the following: Return code Description STATUS_UNKNOWN_REVISION The security descriptor's revision level is unknown or is not supported.

## 출처

- Microsoft Learn: [RtlGetDaclSecurityDescriptor](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlgetdaclsecuritydescriptor)
