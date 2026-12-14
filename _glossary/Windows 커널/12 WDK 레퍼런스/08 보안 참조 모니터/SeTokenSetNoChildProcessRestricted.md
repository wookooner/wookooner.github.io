---
title: "SeTokenSetNoChildProcessRestricted"
ko: "자식 프로세스 제한 플래그 설정"
kind: function
summary: "SeTokenSetNoChildProcessRestricted 루틴은 토큰에 TOKEN_AUDIT_NO_CHILD_PROCESS 또는 TOKEN_AUDIT_NO_CHILD_PROCESS 플래그를 설정한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Security Reference Monitor]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-setokensetnochildprocessrestricted"
---

## 공식 설명

> The SeTokenSetNoChildProcessRestricted routine sets the TOKEN_AUDIT_NO_CHILD_PROCESS or TOKEN_AUDIT_NO_CHILD_PROCESS flags in the token.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 10, version 1709. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Token` | in | Specifies a pointer to the access token. |  |
| `UnlessSecure` | in | A pointer to a boolean that indicates that secure process creation should always be enabled. |  |
| `AuditOnly` | in | A pointer to a boolean that indicates if the mitigation should be enabled in audit-only mode. |  |

## 출처

- Microsoft Learn: [SeTokenSetNoChildProcessRestricted](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-setokensetnochildprocessrestricted)
