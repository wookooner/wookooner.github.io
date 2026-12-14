---
title: "ObReleaseObjectSecurity"
ko: "객체 보안 설명자 해제"
kind: function
summary: "ObReleaseObjectSecurity 루틴은 ObGetObjectSecurity의 짝이 되는 루틴이다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Object Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-obreleaseobjectsecurity"
---

## 공식 설명

> The ObReleaseObjectSecurity routine is the reciprocal to ObGetObjectSecurity.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SecurityDescriptor` | in | Pointer to the buffered SECURITY_DESCRIPTOR to be released. |  |
| `MemoryAllocated` | in | Specifies the value also obtained from ObGetObjectSecurity. |  |

## 출처

- Microsoft Learn: [ObReleaseObjectSecurity](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-obreleaseobjectsecurity)
