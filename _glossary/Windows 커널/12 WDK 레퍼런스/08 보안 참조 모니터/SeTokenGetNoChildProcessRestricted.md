---
title: "SeTokenGetNoChildProcessRestricted"
ko: "자식 프로세스 제한 상태 조회"
kind: function
summary: "SeTokenGetNoChildProcessRestricted 루틴은 자식 프로세스 금지 완화 기능의 상태를 확인한다. 강제 적용과 감사 전용을 동시에 적용할 수는 없다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Security Reference Monitor]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-setokengetnochildprocessrestricted"
---

## 공식 설명

> The SeTokenGetNoChildProcessRestricted routine determines the state of the no child process mitigation. It is not possible to be enforced and audit-only at the same time.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 10, version 1709. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Token` | in | Specifies a pointer to the access token. |  |
| `Enforced` | out | A pointer to a boolean that returns whether the mitigation is in enforcement mode. |  |
| `UnlessSecure` | out | A pointer to a boolean that returns whether secure process creation is enabled even if process creation is restricted. |  |
| `AuditOnly` | out | A pointer to a boolean that returns whether the mitigation is in audit-only mode. |  |

## 출처

- Microsoft Learn: [SeTokenGetNoChildProcessRestricted](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-setokengetnochildprocessrestricted)
