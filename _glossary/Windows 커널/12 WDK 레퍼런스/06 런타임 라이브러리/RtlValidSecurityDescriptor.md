---
title: "RtlValidSecurityDescriptor"
ko: "보안 설명자 유효성 검사"
kind: function
summary: "RtlValidSecurityDescriptor 루틴은 주어진 보안 설명자의 유효성을 검사한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlvalidsecuritydescriptor"
---

## 공식 설명

> The RtlValidSecurityDescriptor routine checks a given security descriptor's validity.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SecurityDescriptor` | in | Pointer to the SECURITY_DESCRIPTOR to be checked. |  |

## 반환값

RtlValidSecurityDescriptor returns TRUE if the given descriptor is valid.

## 출처

- Microsoft Learn: [RtlValidSecurityDescriptor](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlvalidsecuritydescriptor)
