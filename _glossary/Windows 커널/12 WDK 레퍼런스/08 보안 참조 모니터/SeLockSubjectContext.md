---
title: "SeLockSubjectContext"
ko: "주체 컨텍스트 잠금"
kind: function
summary: "wdm.h의 SeLockSubjectContext 루틴은 캡처된 주체 컨텍스트의 기본 토큰과 가장 토큰을 잠근다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Security Reference Monitor]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-selocksubjectcontext"
---

## 공식 설명

> The SeLockSubjectContext routine in wdm.h locks the primary and impersonation tokens of a captured subject context.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SubjectContext` | in | Pointer to a SECURITY_SUBJECT_CONTEXT structure returned by a call to SeCaptureSubjectContext. |  |

## 출처

- Microsoft Learn: [SeLockSubjectContext](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-selocksubjectcontext)
