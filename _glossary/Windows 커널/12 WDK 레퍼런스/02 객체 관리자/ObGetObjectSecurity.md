---
title: "ObGetObjectSecurity"
ko: "객체 보안 설명자 가져오기"
kind: function
summary: "ObGetObjectSecurity 루틴은 지정한 객체의 보안 설명자를 가져온다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Object Manager]]"
related: ["[[ObReferenceObjectByHandle]]", "[[ObReleaseObjectSecurity]]", "[[보안 설명자]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-obgetobjectsecurity"
---

## 공식 설명

> The ObGetObjectSecurity routine gets the security descriptor for a given object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Object` | in | Pointer to the object. |  |
| `SecurityDescriptor` | out | Pointer to a caller-supplied variable that this routine sets to the address of a buffer containing the SECURITY_DESCRIPTOR for the given object. | [[보안 설명자]] |
| `MemoryAllocated` | out | Pointer to a caller-supplied variable that this routine sets to TRUE if it allocated a buffer to contain the security descriptor. |  |

## 반환값

ObGetObjectSecurity either returns STATUS_SUCCESS or an error status, such as STATUS_INSUFFICIENT_RESOURCES if it could not allocate enough memory to return the requested information.

## 출처

- Microsoft Learn: [ObGetObjectSecurity](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-obgetobjectsecurity)
