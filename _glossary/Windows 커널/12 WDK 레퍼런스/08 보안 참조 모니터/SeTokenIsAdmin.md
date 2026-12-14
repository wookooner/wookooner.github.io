---
title: "SeTokenIsAdmin"
ko: "토큰의 관리자 그룹 포함 확인"
kind: function
summary: "SeTokenIsAdmin 루틴은 토큰에 로컬 관리자 그룹이 포함되어 있는지 확인한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Security Reference Monitor]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-setokenisadmin"
---

## 공식 설명

> The SeTokenIsAdmin routine determines whether a token contains the local administrators group.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Token` | in | Pointer to the token. |  |

## 반환값

SeTokenIsAdmin returns TRUE if the token contains the local administrators group, FALSE otherwise.

## 출처

- Microsoft Learn: [SeTokenIsAdmin](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-setokenisadmin)
