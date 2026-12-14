---
title: "RtlValidRelativeSecurityDescriptor"
ko: "상대 보안 설명자 유효성 검사"
kind: function
summary: "RtlValidRelativeSecurityDescriptor 루틴은 자체 상대 보안 설명자의 유효성을 검사한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlvalidrelativesecuritydescriptor"
---

## 공식 설명

> The RtlValidRelativeSecurityDescriptor routine checks the validity of a self-relative security descriptor.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SecurityDescriptorInput` | in | A pointer to the buffer that contains the security descriptor in self-relative format. |  |
| `SecurityDescriptorLength` | in | The size of the SecurityDescriptorInput structure. |  |
| `RequiredInformation` | in | A SECURITY_INFORMATION value that specifies the information that is required to be contained in the security descriptor. |  |

## 반환값

RtlValidRelativeSecurityDescriptor returns TRUE if the security descriptor is valid and includes the information that the RequiredInformation parameter specifies.

## 출처

- Microsoft Learn: [RtlValidRelativeSecurityDescriptor](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlvalidrelativesecuritydescriptor)
