---
title: "ZwSetSecurityObject"
ko: "객체 보안 상태 설정"
kind: function
summary: "ZwSetSecurityObject 루틴은 객체의 보안 상태를 설정한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Object Manager]]"
related: ["[[보안 설명자]]", "[[ZwQuerySecurityObject]]", "[[NtSetSecurityObject]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwsetsecurityobject"
---

## 공식 설명

> The ZwSetSecurityObject routine sets an object's security state.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Handle` | in | Handle for the object whose security state is to be set. |  |
| `SecurityInformation` | in | A SECURITY_INFORMATIONvalue specifying the information to be set. |  |
| `SecurityDescriptor` | in | Pointer to the security descriptor to be set for the object. |  |

## 반환값

ZwSetSecurityObject returns STATUS_SUCCESS or an appropriate error status.

## 출처

- Microsoft Learn: [ZwSetSecurityObject](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwsetsecurityobject)
