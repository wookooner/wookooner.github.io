---
title: "RtlSetDaclSecurityDescriptor"
ko: "보안 설명자 DACL 설정"
kind: function
summary: "RtlSetDaclSecurityDescriptor 루틴은 절대 형식 보안 설명자의 DACL 정보를 설정하며, 보안 설명자에 이미 DACL이 있으면 이를 대체한다."
defined_in: "wdm.h · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode)"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlsetdaclsecuritydescriptor"
---

## 공식 설명

> The RtlSetDaclSecurityDescriptor routine sets the DACL information of an absolute-format security descriptor, or if there is already a DACL present in the security descriptor, it is superseded.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode) |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SecurityDescriptor` | in, out | A pointer to a SECURITY_DESCRIPTOR structure. |  |
| `DaclPresent` | in | Whether to indicate that a DACL is present in the security descriptor. |  |
| `Dacl` | in, optional | A pointer to the DACL for the security descriptor. |  |
| `DaclDefaulted` | in, optional | Whether the DACL was supplied by some default mechanism, or was explicitly specified by the caller. |  |

## 반환값

RtlSetDaclSecurityDescriptor can return one of the following status values.

## 출처

- Microsoft Learn: [RtlSetDaclSecurityDescriptor](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlsetdaclsecuritydescriptor)
