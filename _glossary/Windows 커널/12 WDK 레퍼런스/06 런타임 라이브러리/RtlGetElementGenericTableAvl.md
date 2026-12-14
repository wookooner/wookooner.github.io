---
title: "RtlGetElementGenericTableAvl"
ko: "AVL 테이블 요소 데이터 조회"
kind: function
summary: "RtlGetElementGenericTableAvl 루틴은 특정 제네릭 AVL(Adelson-Velsky/Landis) 테이블 요소에 대해 호출자가 제공한 데이터의 포인터를 반환한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlgetelementgenerictableavl"
---

## 공식 설명

> The RtlGetElementGenericTableAvl routine returns a pointer to the caller-supplied data for a particular generic Adelson-Velsky/Landis (AVL) table element.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | Any level (see Remarks) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available with Windows XP. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Table` | in | Pointer to the generic AVL table (RTL_AVL_TABLE) from which the Ith element is to be retrieved. |  |
| `I` | in | Index of the element selected. |  |

## 반환값

RtlGetElementGenericTableAvl returns a pointer to the caller-supplied data for the Ith element in the generic AVL table.

## 출처

- Microsoft Learn: [RtlGetElementGenericTableAvl](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlgetelementgenerictableavl)
