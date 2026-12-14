---
title: "RtlAbsoluteToSelfRelativeSD"
ko: "절대 SD를 자체 상대 SD로 변환"
kind: function
summary: "RtlAbsoluteToSelfRelativeSD 루틴은 절대 형식의 보안 설명자를 템플릿으로 사용하여 자체 상대 형식의 새 보안 설명자를 만든다."
defined_in: "ntifs.h · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode)"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlabsolutetoselfrelativesd"
---

## 공식 설명

> The RtlAbsoluteToSelfRelativeSD routine creates a new security descriptor in self-relative format by using a security descriptor in absolute format as a template.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode) |
| 최소 지원 | Windows Server 2003 SP1 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `AbsoluteSecurityDescriptor` | in | Pointer to a caller-allocated buffer that contains a SECURITY_DESCRIPTOR structure in absolute format. |  |
| `SelfRelativeSecurityDescriptor` | out | Pointer to a caller-allocated buffer that receives a security descriptor in self-relative format. |  |
| `BufferLength` | in, out | Pointer to a caller-allocated variable that specifies the size, in bytes, of the buffer pointed to by the SelfRelativeSecurityDescriptor parameter. |  |

## 반환값

RtlAbsoluteToSelfRelativeSD returns STATUS_SUCCESS or an appropriate NTSTATUS value such as one of the following: Return code Description STATUS_BAD_DESCRIPTOR_FORMAT The buffer pointed to by the AbsoluteSecurityDescriptor parameter did not contain a SECURITY_DESCRIPTOR structure in absolute format.

## 출처

- Microsoft Learn: [RtlAbsoluteToSelfRelativeSD](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlabsolutetoselfrelativesd)
