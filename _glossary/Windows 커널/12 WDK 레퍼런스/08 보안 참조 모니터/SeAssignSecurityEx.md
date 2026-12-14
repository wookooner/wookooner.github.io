---
title: "SeAssignSecurityEx"
ko: "새 객체 보안 설명자 생성(확장)"
kind: function
summary: "SeAssignSecurityEx 루틴은 상위 디렉터리의 보안 설명자, 객체의 명시적 보안 설명자, 객체 형식이라는 선택적 매개변수를 바탕으로 새 객체의 자체 상대 보안 설명자를 만든다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Security Reference Monitor]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-seassignsecurityex"
---

## 공식 설명

> The SeAssignSecurityEx routine builds a self-relative security descriptor for a new object given the following optional parameters:\_a security descriptor of the object's parent directory, an explicit security descriptor for the object, and the object type.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ParentDescriptor` | in, optional | Pointer to the SECURITY_DESCRIPTOR of the parent object that contains the new object being created. |  |
| `ExplicitDescriptor` | in, optional | Pointer to an explicit SECURITY_DESCRIPTOR that is applied to the new object. |  |
| `NewDescriptor` | out | Receives a pointer to the returned SECURITY_DESCRIPTOR. |  |
| `ObjectType` | in, optional | Pointer to a GUID for the type of object being created. |  |
| `IsDirectoryObject` | in | Specifies whether the new object is a directory object. |  |
| `AutoInheritFlags` | in | Specifies the type of automatic inheritance that is applied to access control entries (ACE) in the access control lists (ACL) specified by ParentDescriptor. |  |
| `SubjectContext` | in | Pointer to a security context of the subject that is creating the object. |  |
| `GenericMapping` | in | Pointer to an array of access mask values that specify the mapping between each generic rights to object-specific rights. |  |
| `PoolType` | in | This parameter is unused. |  |

## 반환값

SeAssignSecurityEx returns one of the following values: Return code Description STATUS_SUCCESS The assignment was successful.

## 출처

- Microsoft Learn: [SeAssignSecurityEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-seassignsecurityex)
