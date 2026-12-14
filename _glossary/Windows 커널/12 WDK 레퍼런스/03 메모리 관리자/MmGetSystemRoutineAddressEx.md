---
title: "MmGetSystemRoutineAddressEx"
ko: "시스템 모듈 함수 주소 반환"
kind: function
summary: "MmGetSystemRoutineAddressEx 함수는 지정한 시스템 모듈에서 지정한 함수의 주소를 반환한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmgetsystemroutineaddressex"
---

## 공식 설명

> The MmGetSystemRoutineAddressEx function returns the address of the specified function in the specified system module.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Xbox |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ModuleName` |  |  |  |
| `FunctionName` |  |  |  |

## 반환값

If the specified module is not in the loaded module list, the specified loaded module is the kernel or the HAL, or the specified function cannot be located, then NULL is returned.

## 출처

- Microsoft Learn: [MmGetSystemRoutineAddressEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmgetsystemroutineaddressex)
