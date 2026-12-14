---
title: "SeTokenIsRestricted"
ko: "제한 토큰 여부 확인"
kind: function
summary: "SeTokenIsRestricted 루틴은 토큰에 제한 보안 식별자(SID) 목록이 포함되어 있는지 확인한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Security Reference Monitor]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-setokenisrestricted"
---

## 공식 설명

> The SeTokenIsRestricted routine determines whether a token contains a list of restricting security identifiers (SID).

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Token` | in | Pointer to the access token to test. |  |

## 반환값

SeTokenIsRestricted returns TRUE if the token contains a list of restricting SIDs, FALSE otherwise.

## 출처

- Microsoft Learn: [SeTokenIsRestricted](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-setokenisrestricted)
