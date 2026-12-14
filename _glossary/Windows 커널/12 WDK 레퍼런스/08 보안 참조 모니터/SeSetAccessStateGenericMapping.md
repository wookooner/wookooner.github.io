---
title: "SeSetAccessStateGenericMapping"
ko: "ACCESS_STATE 일반 매핑 설정"
kind: function
summary: "SeSetAccessStateGenericMapping 루틴은 ACCESS_STATE 구조체의 일반 매핑 필드를 설정한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Security Reference Monitor]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-sesetaccessstategenericmapping"
---

## 공식 설명

> The SeSetAccessStateGenericMapping routine sets the generic mapping field of an ACCESS_STATE structure.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `AccessState` | in, out | Pointer to the ACCESS_STATE structure to be modified. |  |
| `GenericMapping` | in | Pointer to a GENERIC_MAPPING structure to be copied into the ACCESS_STATE structure specified by AccessState. |  |

## 출처

- Microsoft Learn: [SeSetAccessStateGenericMapping](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-sesetaccessstategenericmapping)
