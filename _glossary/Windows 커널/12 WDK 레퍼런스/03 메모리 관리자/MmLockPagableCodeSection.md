---
title: "MmLockPagableCodeSection"
ko: "페이지 가능 코드 섹션 잠금"
kind: function
summary: "MmLockPagableCodeSection 루틴은 특수 컴파일러 지시문으로 표시된 드라이버 루틴 집합을 포함하는 드라이버 코드 섹션을 시스템 공간에 잠근다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
related: ["[[MmLockPagableDataSection]]", "[[MmLockPagableSectionByHandle]]", "[[MmPageEntireDriver]]", "[[MmResetDriverPaging]]", "[[MmUnlockPagableImageSection]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmlockpagablecodesection"
---

## 공식 설명

> The MmLockPagableCodeSection routine locks a section of driver code, containing a set of driver routines marked with a special compiler directive, into system space.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Address` | in | Specifies a symbolic address. |  |

## 출처

- Microsoft Learn: [MmLockPagableCodeSection](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmlockpagablecodesection)
