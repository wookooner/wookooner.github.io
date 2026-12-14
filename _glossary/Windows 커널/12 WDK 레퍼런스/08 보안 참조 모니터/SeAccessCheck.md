---
title: "SeAccessCheck"
ko: "접근 권한 부여 여부 판정"
kind: function
summary: "보안 설명자와 객체 소유자로 보호되는 객체에 요청된 접근 권한을 부여할 수 있는지 판정한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Security Reference Monitor]]"
related: ["[[GENERIC_MAPPING]]", "[[IoGetFileObjectGenericMapping]]", "[[PRIVILEGE_SET]]", "[[SE_EXPORTS]]", "[[보안 설명자]]", "[[SeFreePrivileges]]", "[[SeValidSecurityDescriptor]]", "[[SECURITY_SUBJECT_CONTEXT]]", "[[ACCESS_MASK]]", "[[PreviousMode]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-seaccesscheck"
---

## 공식 설명

> The SeAccessCheck routine determines whether the requested access rights can be granted to an object protected by a security descriptor and an object owner.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SecurityDescriptor` | in | Pointer to the SECURITY_DESCRIPTOR structure that describes the security descriptor protecting the object being accessed. | [[보안 설명자]] |
| `SubjectSecurityContext` | in | Pointer to the opaque SECURITY_SUBJECT_CONTEXT structure that specifies the subject's captured security context. | [[SECURITY_SUBJECT_CONTEXT]] |
| `SubjectContextLocked` | in | Boolean value that indicates whether the user's subject context is locked, so that it does not have to be locked again. |  |
| `DesiredAccess` | in | Specifies the ACCESS_MASK bitmask for the access rights that the caller is attempting to acquire. | [[ACCESS_MASK]] |
| `PreviouslyGrantedAccess` | in | Specifies the ACCESS_MASK bitmask of access rights already granted, such as access rights granted as a result of holding a privilege. | [[ACCESS_MASK]] |
| `Privileges` | out | Pointer to a caller-supplied variable to be set to the address of the PRIVILEGE_SET structure that will be used as part of the access validation, or this parameter can be NULL. | [[PRIVILEGE_SET]], [[SeFreePrivileges]] |
| `GenericMapping` | in | Pointer to the GENERIC_MAPPING structure associated with this object type. | [[GENERIC_MAPPING]] |
| `AccessMode` | in | Specifies the access mode to be used in the check, either UserMode or KernelMode. | [[PreviousMode]], [[PreviousMode]] |
| `GrantedAccess` | out | Pointer to a returned access mask indicating the granted access. |  |
| `AccessStatus` | out | Pointer to the status value indicating why access was denied. |  |

## 반환값

If access is allowed, SeAccessCheck returns TRUE.

## 출처

- Microsoft Learn: [SeAccessCheck](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-seaccesscheck)
