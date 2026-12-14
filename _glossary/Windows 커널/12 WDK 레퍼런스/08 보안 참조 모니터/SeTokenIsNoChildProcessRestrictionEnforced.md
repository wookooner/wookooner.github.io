---
title: "SeTokenIsNoChildProcessRestrictionEnforced"
ko: "자식 프로세스 제한 강제 여부 확인"
kind: function
summary: "SeTokenIsNoChildProcessRestrictionEnforced 루틴은 토큰에 자식 프로세스 금지 제한이 있는지 확인한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Security Reference Monitor]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-setokenisnochildprocessrestrictionenforced"
---

## 공식 설명

> The SeTokenIsNoChildProcessRestrictionEnforced routine determines if the token carries the no child process restriction.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 10, version 1709. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Token` | in | Specifies a pointer to the access token. |  |
| `UnlessSecure` | out, optional | Optionally provides a pointer to the value that will be set to TRUE when secure process creation is enabled even if process creation is restricted. |  |

## 반환값

This routine returns TRUE if Token carries the no child process restriction.

## 출처

- Microsoft Learn: [SeTokenIsNoChildProcessRestrictionEnforced](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-setokenisnochildprocessrestrictionenforced)
