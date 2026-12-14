---
title: "RtlLengthSecurityDescriptor"
ko: "보안 설명자 크기 반환"
kind: function
summary: "RtlLengthSecurityDescriptor 루틴은 지정한 보안 설명자의 크기를 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtllengthsecuritydescriptor"
---

## 공식 설명

> The RtlLengthSecurityDescriptor routine returns the size of a given security descriptor.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows 2000 and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SecurityDescriptor` | in | Pointer to a SECURITY_DESCRIPTOR. |  |

## 반환값

RtlLengthSecurityDescriptor returns the size in bytes of the descriptor.

## 출처

- Microsoft Learn: [RtlLengthSecurityDescriptor](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtllengthsecuritydescriptor)
