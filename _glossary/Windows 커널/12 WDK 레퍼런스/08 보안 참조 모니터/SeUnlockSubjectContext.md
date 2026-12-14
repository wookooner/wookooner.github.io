---
title: "SeUnlockSubjectContext"
ko: "주체 컨텍스트 잠금 해제"
kind: function
summary: "wdm.h의 SeUnlockSubjectContext 루틴은 SeLockSubjectContext 호출로 잠긴 캡처된 주체 컨텍스트의 토큰을 잠금 해제한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Security Reference Monitor]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-seunlocksubjectcontext"
---

## 공식 설명

> The SeUnlockSubjectContext routine in wdm.h unlocks the tokens of a captured subject context that were locked by a call to SeLockSubjectContext.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SubjectContext` | in | Pointer to a SECURITY_SUBJECT_CONTEXT structure whose tokens are to be unlocked. |  |

## 출처

- Microsoft Learn: [SeUnlockSubjectContext](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-seunlocksubjectcontext)
