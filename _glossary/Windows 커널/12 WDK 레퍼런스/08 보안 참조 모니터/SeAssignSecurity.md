---
title: "SeAssignSecurity"
ko: "새 객체 보안 설명자 생성"
kind: function
summary: "SeAssignSecurity 루틴은 상위 디렉터리의 보안 설명자와 원래 요청된 객체 보안 정보를 바탕으로 새 객체의 자체 상대 보안 설명자를 만든다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Security Reference Monitor]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-seassignsecurity"
---

## 공식 설명

> The SeAssignSecurity routine builds a self-relative security descriptor for a new object, given the security descriptor of its parent directory and any originally requested security for the object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows 2000 and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ParentDescriptor` | in, optional | Pointer to a buffer containing the SECURITY_DESCRIPTOR for the parent directory, if any, containing the new object being created. |  |
| `ExplicitDescriptor` | in, optional | Pointer to a buffer containing the SECURITY_DESCRIPTOR specified by the user that is applied to the new object. |  |
| `NewDescriptor` | out | Receives a pointer to the returned SECURITY_DESCRIPTOR. |  |
| `IsDirectoryObject` | in | Specifies whether the new object is a directory object. |  |
| `SubjectContext` | in | Pointer to a buffer containing the security context of the subject creating the object. |  |
| `GenericMapping` | in | Pointer to the GENERIC_MAPPING structure that describes the mapping from each generic right to the implied nongeneric rights. |  |
| `PoolType` | in | This parameter is unused. |  |

## 반환값

SeAssignSecurity can return one of the following: Return code Description STATUS_SUCCESS The assignment was successful.

## 출처

- Microsoft Learn: [SeAssignSecurity](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-seassignsecurity)
