---
title: "RtlAddAccessAllowedAceEx"
ko: "액세스 허용 ACE 추가(확장)"
kind: function
summary: "RtlAddAccessAllowedAceEx 함수에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
related: ["[[ACL]]", "[[RtlCreateAcl]]", "[[RtlCreateSecurityDescriptor]]", "[[RtlCreateSecurityDescriptorRelative]]", "[[RtlLengthSecurityDescriptor]]", "[[RtlSetDaclSecurityDescriptor]]", "[[RtlSetOwnerSecurityDescriptor]]", "[[RtlValidSecurityDescriptor]]", "[[SID]]", "[[SeAssignSecurity]]", "[[NtCreateFile]]", "[[RtlAddAccessAllowedAce]]", "[[ACE]]", "[[ACCESS_MASK]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtladdaccessallowedaceex"
---

## 공식 설명

> Learn more about the RtlAddAccessAllowedAceEx function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Acl` | in, out | A pointer to a caller-allocated buffer that contains the ACL to be modified. |  |
| `AceRevision` | in | ACL revision level of the ACE to be added. |  |
| `AceFlags` | in | Bitmask specifying the inherit flags of the ACE to be added. |  |
| `AccessMask` | in | A bitmask of one or more ACCESS_MASK flags that specify the access rights to be granted to the specified SID. | [[NtCreateFile]], [[ACCESS_MASK]], [[ACCESS_MASK]], [[ZwCreateFile]] |
| `Sid` | in | A pointer to the SID structure that represents a user, group, or logon account that is being granted access. |  |

## 반환값

RtlAddAccessAllowedAceEx can return one of the following values: | Return code | Description | | ----------- | ----------- | | STATUS_SUCCESS | The ACE was successfully added. | | STATUS_ALLOTTED_SPACE_EXCEEDED | A new ACE does not fit into the ACL.

## 출처

- Microsoft Learn: [RtlAddAccessAllowedAceEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtladdaccessallowedaceex)
