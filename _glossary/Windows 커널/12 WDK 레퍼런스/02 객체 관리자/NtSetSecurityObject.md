---
title: "NtSetSecurityObject"
ko: "객체 보안 설정"
kind: function
summary: "NtSetSecurityObject 루틴에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Object Manager]]"
related: ["[[보안 설명자]]", "[[NtQuerySecurityObject]]", "[[ZwSetSecurityObject]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntsetsecurityobject"
---

## 공식 설명

> Learn more about the NtSetSecurityObject routine.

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
| `SecurityInformation` | in | SECURITY_INFORMATION value specifying the information to be set as a combination of one or more of the following. \| Value \| Meaning \| \| ----- \| ------- \| \| OWNER_SECURITY_INFORMATION \| Indicates the owner identifier of… |  |
| `SecurityDescriptor` | in | Pointer to the security descriptor to be set for the object. |  |

## 반환값

NtSetSecurityObject returns STATUS_SUCCESS or an appropriate error status.

## 출처

- Microsoft Learn: [NtSetSecurityObject](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntsetsecurityobject)
