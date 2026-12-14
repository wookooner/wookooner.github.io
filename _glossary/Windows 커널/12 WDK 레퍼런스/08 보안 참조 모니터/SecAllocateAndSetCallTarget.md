---
title: "SecAllocateAndSetCallTarget"
ko: "호출 대상 할당 및 설정"
kind: function
summary: "SecAllocateAndSetCallTarget 함수에 대해 설명한다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Security Reference Monitor]]"
related: ["[[SecAllocateAndSetIPAddress]]", "[[SecFreeCallContext]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-secallocateandsetcalltarget"
---

## 공식 설명

> Learn more about the SecAllocateAndSetCallTarget function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| 최소 지원 | Windows 11, version 24H2 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `lpIpAddress` | in, optional |  |  |
| `cchIpAddress` | in |  |  |
| `TargetName` | in, optional |  |  |
| `FreeCallContext` | out |  |  |

## 반환값

SecAllocateAndSetCallTarget returns SEC_E_OK if the operation is successful.

## 출처

- Microsoft Learn: [SecAllocateAndSetCallTarget](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-secallocateandsetcalltarget)
