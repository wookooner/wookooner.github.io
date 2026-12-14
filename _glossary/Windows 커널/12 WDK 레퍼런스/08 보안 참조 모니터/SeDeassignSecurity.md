---
title: "SeDeassignSecurity"
ko: "보안 설명자 메모리 해제"
kind: function
summary: "SeDeassignSecurity 루틴은 SeAssignSecurity로 할당된 보안 설명자와 연결된 메모리를 해제한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Security Reference Monitor]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-sedeassignsecurity"
---

## 공식 설명

> The SeDeassignSecurity routine deallocates the memory associated with a security descriptor that was assigned using SeAssignSecurity.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows 2000 and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SecurityDescriptor` | in, out | Pointer to the buffered SECURITY_DESCRIPTOR being released. |  |

## 반환값

If the deallocation succeeds, SeDeassignSecurity returns STATUS_SUCCESS.

## 출처

- Microsoft Learn: [SeDeassignSecurity](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-sedeassignsecurity)
