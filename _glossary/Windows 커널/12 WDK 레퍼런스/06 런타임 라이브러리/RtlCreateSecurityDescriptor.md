---
title: "RtlCreateSecurityDescriptor"
ko: "보안 설명자 초기화"
kind: function
summary: "RtlCreateSecurityDescriptor 루틴은 새 절대 형식 보안 설명자를 초기화하며, 반환 시 보안 설명자는 시스템 ACL, 임의 ACL, 소유자, 기본 그룹이 없고 모든 제어 플래그가 0인 상태로 초기화된다."
defined_in: "wdm.h · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode)"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlcreatesecuritydescriptor"
---

## 공식 설명

> The RtlCreateSecurityDescriptor routine initializes a new absolute-format security descriptor. On return, the security descriptor is initialized with no system ACL, no discretionary ACL, no owner, no primary group, and all control flags set to zero.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode) |
| 최소 지원 | Available in Windows 2000 and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SecurityDescriptor` | out | Pointer to the buffer for the SECURITY_DESCRIPTOR to be initialized. |  |
| `Revision` | in | Specifies the revision level to assign to the security descriptor. |  |

## 반환값

RtlCreateSecurityDescriptor can return one of the following.

## 출처

- Microsoft Learn: [RtlCreateSecurityDescriptor](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlcreatesecuritydescriptor)
