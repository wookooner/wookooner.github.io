---
title: "KeInitializeMutant"
ko: "뮤턴트 초기화(내부용)"
kind: function
summary: "Microsoft는 KeInitializeMutant 함수를 내부 전용으로 예약해 두었으며, 코드에서 사용하지 말아야 한다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-keinitializemutant"
---

## 공식 설명

> Microsoft reserves the KeInitializeMutant function for internal use only. Don't use this function in your code.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Mutant` |  |  |  |
| `InitialOwner` |  |  |  |

## 출처

- Microsoft Learn: [KeInitializeMutant](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-keinitializemutant)
