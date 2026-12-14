---
title: "SeCaptureSubjectContextEx"
ko: "주체 컨텍스트 캡처(확장)"
kind: function
summary: "SeCaptureSubjectContextEx 함수에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Security Reference Monitor]]"
related: ["[[SeLockSubjectContext]]", "[[SePrivilegeCheck]]", "[[SeQueryAuthenticationIdToken]]", "[[SeQueryInformationToken]]", "[[SeQuerySubjectContextToken]]", "[[SeReleaseSubjectContext]]", "[[SeUnlockSubjectContext]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-secapturesubjectcontextex"
---

## 공식 설명

> Learn more about the SeCaptureSubjectContextEx function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows Vista |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Thread` | in |  |  |
| `Process` | in |  |  |
| `SubjectContext` | out |  |  |

## 출처

- Microsoft Learn: [SeCaptureSubjectContextEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-secapturesubjectcontextex)
