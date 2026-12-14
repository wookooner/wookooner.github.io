---
title: "KeSaveFloatingPointState"
ko: "부동소수점 상태 저장"
kind: function
summary: "KeSaveFloatingPointState 루틴은 호출자가 부동소수점 연산을 수행할 수 있도록 비휘발성 부동소수점 컨텍스트를 저장한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kesavefloatingpointstate"
---

## 공식 설명

> The KeSaveFloatingPointState routine saves the nonvolatile floating-point context so the caller can carry out floating-point operations.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FloatSave` | out | Pointer to a caller-allocated resident buffer, which must be at least sizeof(KFLOATING_SAVE). |  |

## 반환값

KeSaveFloatingPointState returns STATUS_SUCCESS if it saved the current thread's floating-point context and set up a fresh floating-point context for the caller.

## 출처

- Microsoft Learn: [KeSaveFloatingPointState](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kesavefloatingpointstate)
