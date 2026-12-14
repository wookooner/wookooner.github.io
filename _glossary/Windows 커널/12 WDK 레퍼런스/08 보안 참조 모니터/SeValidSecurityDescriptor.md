---
title: "SeValidSecurityDescriptor"
ko: "보안 설명자 구조 유효성 검사"
kind: function
summary: "SeValidSecurityDescriptor 루틴은 주어진 보안 설명자가 구조적으로 유효한지 여부를 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Security Reference Monitor]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-sevalidsecuritydescriptor"
---

## 공식 설명

> The SeValidSecurityDescriptor routine returns whether a given security descriptor is structurally valid.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows 2000 and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Length` | in | Specifies the size in bytes of the given security descriptor. |  |
| `SecurityDescriptor` | in | Pointer to the self-relative SECURITY_DESCRIPTOR, which must be buffered somewhere in system space. |  |

## 반환값

SeValidSecurityDescriptor returns TRUE if the buffered security descriptor is structurally valid.

## 출처

- Microsoft Learn: [SeValidSecurityDescriptor](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-sevalidsecuritydescriptor)
