---
title: "RtlSelfRelativeToAbsoluteSD"
ko: "자체 상대 SD를 절대 SD로 변환"
kind: function
summary: "RtlSelfRelativeToAbsoluteSD 루틴은 자체 상대 형식의 보안 설명자를 템플릿으로 사용하여 절대 형식의 새 보안 설명자를 만든다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlselfrelativetoabsolutesd"
---

## 공식 설명

> The RtlSelfRelativeToAbsoluteSD routine creates a new security descriptor in absolute format by using a security descriptor in self-relative format as a template.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows Server 2003 SP1 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SelfRelativeSecurityDescriptor` | in | Pointer to a caller-allocated buffer that contains a SECURITY_DESCRIPTOR structure in self-relative format. |  |
| `AbsoluteSecurityDescriptor` | out | Pointer to a caller-allocated buffer that receives the main body of an absolute-format security descriptor. |  |
| `AbsoluteSecurityDescriptorSize` | in, out | Pointer to a caller-allocated variable that specifies the size, in bytes, of the buffer pointed to by the AbsoluteSecurityDescriptor parameter. |  |
| `Dacl` | out | Pointer to a caller-allocated buffer that receives the DACL of the absolute-format security descriptor. |  |
| `DaclSize` | in, out | Pointer to a caller-allocated variable that specifies the size, in bytes, of the buffer pointed to by the Dacl parameter. |  |
| `Sacl` | out | Pointer to a caller-allocated buffer that receives the SACL of the absolute-format security descriptor. |  |
| `SaclSize` | in, out | Pointer to a caller-allocated variable that specifies the size, in bytes, of the buffer pointed to by the Sacl parameter. |  |
| `Owner` | out | Pointer to a caller-allocated buffer that receives the SID of the owner of the absolute-format security descriptor. |  |
| `OwnerSize` | in, out | Pointer to a caller-allocated variable that specifies the size, in bytes, of the buffer pointed to by the Owner parameter. |  |
| `PrimaryGroup` | out | Pointer to a caller-allocated buffer that receives the SID of the primary group of the absolute-format security descriptor. |  |
| `PrimaryGroupSize` | in, out | Pointer to a caller-allocated variable that specifies the size, in bytes, of the buffer pointed to by the PrimaryGroup parameter. |  |

## 반환값

RtlSelfRelativeToAbsoluteSD returns STATUS_SUCCESS or an appropriate NTSTATUS value such as one of the following: Return code Description STATUS_BAD_DESCRIPTOR_FORMAT The buffer pointed to by the AbsoluteSecurityDescriptor parameter did not contain a SECURITY_DESCRIPTOR structure in absolute format.

## 출처

- Microsoft Learn: [RtlSelfRelativeToAbsoluteSD](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlselfrelativetoabsolutesd)
