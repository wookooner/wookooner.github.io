---
title: "PsReferencePrimaryToken"
ko: "기본 토큰 참조"
kind: function
summary: "PsReferencePrimaryToken 함수에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Process Manager]]"
related: ["[[ObDereferenceObject]]", "[[PsDereferencePrimaryToken]]", "[[PsReferenceImpersonationToken]]", "[[SeQueryInformationToken]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psreferenceprimarytoken"
---

## 공식 설명

> Learn more about the PsReferencePrimaryToken function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Process` | in, out | Pointer to the process whose primary token's reference count is to be incremented. |  |

## 반환값

PsReferencePrimaryToken returns a pointer to the primary token for the given process.

## 출처

- Microsoft Learn: [PsReferencePrimaryToken](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psreferenceprimarytoken)
