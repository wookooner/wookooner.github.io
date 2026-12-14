---
title: "RtlAddAccessAllowedAce"
ko: "액세스 허용 ACE 추가"
kind: function
summary: "RtlAddAccessAllowedAce 루틴은 액세스 허용 액세스 제어 항목(ACE)을 액세스 제어 목록(ACL)에 추가한다. 액세스는 지정한 보안 식별자(SID)에 부여된다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtladdaccessallowedace"
---

## 공식 설명

> The RtlAddAccessAllowedAce routine adds an access-allowed access control entry (ACE) to an access control list (ACL). The access is granted to the specified security identifier (SID).

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Acl` | in, out | Pointer to a caller-allocated buffer containing the ACL to be modified. |  |
| `AceRevision` | in | ACL revision level of the ACE to be added. |  |
| `AccessMask` | in | Bitmask of one or more ACCESS_MASK flags specifying the access rights to be granted to the specified SID. |  |
| `Sid` | in | Pointer to the SID structure representing a user, group, or logon account that is being granted access. |  |

## 반환값

RtlAddAccessAllowedAce can return one of the following values: Return code Description STATUS_SUCCESS The ACE was successfully added.

## 출처

- Microsoft Learn: [RtlAddAccessAllowedAce](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtladdaccessallowedace)
