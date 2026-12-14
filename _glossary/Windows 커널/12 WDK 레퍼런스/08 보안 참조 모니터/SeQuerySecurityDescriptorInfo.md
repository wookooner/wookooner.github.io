---
title: "SeQuerySecurityDescriptorInfo"
ko: "보안 설명자 사본 조회"
kind: function
summary: "SeQuerySecurityDescriptorInfo 루틴은 객체의 보안 설명자 사본을 가져온다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Security Reference Monitor]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-sequerysecuritydescriptorinfo"
---

## 공식 설명

> The SeQuerySecurityDescriptorInfo routine retrieves a copy of an object's security descriptor.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SecurityInformation` | in | Pointer to a SECURITY_INFORMATION value specifying which security information is being queried. |  |
| `SecurityDescriptor` | out | Caller-allocated user buffer that SeQuerySecurityDescriptorInfo fills with a copy of the specified security descriptor in self-relative format. |  |
| `Length` | in, out | Pointer to a variable that specifies the size, in bytes, of the buffer pointed to by SecurityDescriptor. |  |
| `ObjectsSecurityDescriptor` | in, out | Pointer to a pointer to an object's security descriptor. |  |

## 반환값

Return code Description STATUS_SUCCESS The call to SeQuerySecurityDescriptorInfo succeeded.

## 출처

- Microsoft Learn: [SeQuerySecurityDescriptorInfo](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-sequerysecuritydescriptorinfo)
