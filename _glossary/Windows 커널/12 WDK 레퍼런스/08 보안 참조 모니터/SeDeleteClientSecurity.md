---
title: "SeDeleteClientSecurity"
ko: "클라이언트 보안 컨텍스트 삭제"
kind: function
summary: "SeDeleteClientSecurity 루틴은 클라이언트 보안 컨텍스트를 삭제한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Security Reference Monitor]]"
related: ["[[SeCreateClientSecurity]]", "[[SeCreateClientSecurityFromSubjectContext]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-sedeleteclientsecurity"
---

## 공식 설명

> The SeDeleteClientSecurity routine deletes a client security context.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ClientContext` |  |  |  |

## 출처

- Microsoft Learn: [SeDeleteClientSecurity](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-sedeleteclientsecurity)
