---
title: "SeFreePrivileges"
ko: "권한 집합 해제"
kind: function
summary: "SeFreePrivileges 루틴은 SeAccessCheck가 반환한 권한 집합을 해제한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Security Reference Monitor]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-sefreeprivileges"
---

## 공식 설명

> The SeFreePrivileges routine frees a privilege set returned by SeAccessCheck.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Privileges` | in | Pointer to the privilege set to be freed. |  |

## 출처

- Microsoft Learn: [SeFreePrivileges](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-sefreeprivileges)
