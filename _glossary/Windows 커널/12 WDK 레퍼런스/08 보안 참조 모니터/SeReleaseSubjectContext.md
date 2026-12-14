---
title: "SeReleaseSubjectContext"
ko: "주체 보안 컨텍스트 해제"
kind: function
summary: "앞서 SeCaptureSubjectContext로 캡처한 주체 보안 컨텍스트를 해제한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Security Reference Monitor]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-sereleasesubjectcontext"
---

## 공식 설명

> The SeReleaseSubjectContext routine in wdm.h releases a subject security context captured by an earlier call to SeCaptureSubjectContext.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SubjectContext` | in, out | Pointer to the captured security context. |  |

## 출처

- Microsoft Learn: [SeReleaseSubjectContext](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-sereleasesubjectcontext)
