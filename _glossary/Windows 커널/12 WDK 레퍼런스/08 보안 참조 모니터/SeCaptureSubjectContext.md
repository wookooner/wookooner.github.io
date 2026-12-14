---
title: "SeCaptureSubjectContext"
ko: "주체 보안 컨텍스트 캡처"
kind: function
summary: "접근 검증과 감사를 위해 호출 스레드의 보안 컨텍스트를 캡처한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Security Reference Monitor]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-secapturesubjectcontext"
---

## 공식 설명

> The SeCaptureSubjectContext routine in wdm.h captures the security context of the calling thread for access validation and auditing.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SubjectContext` | out | Pointer to a caller-allocated SECURITY_SUBJECT_CONTEXT structure. |  |

## 출처

- Microsoft Learn: [SeCaptureSubjectContext](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-secapturesubjectcontext)
