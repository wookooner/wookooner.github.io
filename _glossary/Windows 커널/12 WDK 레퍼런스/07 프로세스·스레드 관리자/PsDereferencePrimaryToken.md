---
title: "PsDereferencePrimaryToken"
ko: "기본 토큰 참조 해제"
kind: function
summary: "PsDereferencePrimaryToken 루틴은 기본 토큰의 참조 횟수를 감소시킨다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psdereferenceprimarytoken"
---

## 공식 설명

> The PsDereferencePrimaryToken routine decrements the reference count of a primary token.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `PrimaryToken` | in | Pointer to the primary token whose reference count is to be decremented. |  |

## 출처

- Microsoft Learn: [PsDereferencePrimaryToken](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psdereferenceprimarytoken)
