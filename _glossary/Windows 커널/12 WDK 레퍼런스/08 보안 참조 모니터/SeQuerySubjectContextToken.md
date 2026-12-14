---
title: "SeQuerySubjectContextToken"
ko: "주체 컨텍스트 토큰 조회"
kind: function
summary: "SeQuerySubjectContextToken 매크로에 대한 설명이다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Security Reference Monitor]]"
related: ["[[PsDereferenceImpersonationToken]]", "[[PsDereferencePrimaryToken]]", "[[SeQueryAuthenticationIdToken]]", "[[SeQueryInformationToken]]", "[[SeTokenIsAdmin]]", "[[SeTokenIsRestricted]]", "[[SeAccessCheck]]", "[[SePrivilegeCheck]]", "[[SeCaptureSubjectContext]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-sequerysubjectcontexttoken"
---

## 공식 설명

> Learn more about the SeQuerySubjectContextToken macro.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SubjectContext` | in | or SeCaptureSubjectContext. | [[SeCaptureSubjectContext]] |

## 출처

- Microsoft Learn: [SeQuerySubjectContextToken](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-sequerysubjectcontexttoken)
