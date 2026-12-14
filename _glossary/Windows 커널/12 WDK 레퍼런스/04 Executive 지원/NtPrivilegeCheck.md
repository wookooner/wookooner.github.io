---
title: "NtPrivilegeCheck"
ko: "권한 활성 여부 검사"
kind: function
summary: "NtPrivilegeCheck 루틴은 지정한 권한 집합이 주체의 액세스 토큰에서 활성화되어 있는지 판별한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Executive Support]]"
related: ["[[PRIVILEGE_SET]]", "[[SeAccessCheck]]", "[[SeAppendPrivileges]]", "[[SeFreePrivileges]]", "[[SeQueryInformationToken]]", "[[SeSinglePrivilegeCheck]]", "[[특권 (Privilege)]]", "[[SePrivilegeCheck]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntprivilegecheck"
---

## 공식 설명

> The NtPrivilegeCheck routine determines whether a specified set of privileges is enabled in the subject's access token.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ClientToken` | in | A handle to a token object representing a client attempting access. |  |
| `RequiredPrivileges` | in, out | Pointer to a PRIVILEGE_SET structure. | [[PRIVILEGE_SET]], [[특권 (Privilege)]], [[SePrivilegeCheck]] |
| `Result` | out | Receives a boolean flag indicating whether the client has all the specified privileges. |  |

## 반환값

NtPrivilegeCheck returns STATUS_SUCCESS on successful completion.

## 출처

- Microsoft Learn: [NtPrivilegeCheck](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntprivilegecheck)
