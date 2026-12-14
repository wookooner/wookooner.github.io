---
title: "RtlCreateSecurityDescriptorRelative"
ko: "자체 상대 보안 설명자 생성"
kind: function
summary: "RtlCreateSecurityDescriptorRelative 루틴은 자체 상대 형식의 새 보안 설명자를 초기화한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlcreatesecuritydescriptorrelative"
---

## 공식 설명

> The RtlCreateSecurityDescriptorRelative routine initializes a new security descriptor in self-relative format.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SecurityDescriptor` | out | Pointer to a caller-allocated buffer, which must be at least sizeof(SECURITY_DESCRIPTOR_RELATIVE), to receive the initialized security descriptor. |  |
| `Revision` | in | Revision level to assign to the security descriptor. |  |

## 반환값

RtlCreateSecurityDescriptorRelative can return one of the following: Return code Description STATUS_SUCCESS The call completed successfully.

## 출처

- Microsoft Learn: [RtlCreateSecurityDescriptorRelative](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlcreatesecuritydescriptorrelative)
