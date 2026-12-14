---
title: "NtQuerySecurityObject"
ko: "객체 보안 설명자 조회"
kind: function
summary: "NtQuerySecurityObject 루틴은 객체의 보안 설명자 복사본을 가져온다. 보안 설명자는 절대 형식 또는 자체 상대 형식일 수 있다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Object Manager]]"
related: ["[[보안 설명자]]", "[[NtSetSecurityObject]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntquerysecurityobject"
---

## 공식 설명

> The NtQuerySecurityObject routine retrieves a copy of an object's security descriptor. A security descriptor can be in absolute or self-relative form.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Handle` | in | Handle for the object whose security descriptor is to be queried. |  |
| `SecurityInformation` | in | A SECURITY_INFORMATION value specifying the information to be queried as a combination of one or more of the following. \| Value \| Meaning \| \| ----- \| ------- \| \| OWNER_SECURITY_INFORMATION \| The object's owner… |  |
| `SecurityDescriptor` | out | Caller-allocated buffer that NtQuerySecurityObject fills with a copy of the specified security descriptor. | [[보안 설명자]] |
| `Length` | in | Size, in bytes, of the buffer pointed to by SecurityDescriptor. |  |
| `LengthNeeded` | out | Pointer to a caller-allocated variable that receives the number of bytes required to store the copied security descriptor. |  |

## 반환값

NtQuerySecurityObject returns STATUS_SUCCESS or an appropriate error status.

## 출처

- Microsoft Learn: [NtQuerySecurityObject](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntquerysecurityobject)
