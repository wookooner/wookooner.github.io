---
title: "KeRestoreFloatingPointState"
ko: "부동소수점 상태 복원"
kind: function
summary: "KeRestoreFloatingPointState 루틴은 앞선 KeSaveFloatingPointState 호출로 저장한 비휘발성 부동소수점 컨텍스트를 복원한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kerestorefloatingpointstate"
---

## 공식 설명

> The KeRestoreFloatingPointState routine restores the nonvolatile floating-point context saved by the preceding call to KeSaveFloatingPointState.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FloatSave` | in | A pointer to the KFLOATING_SAVE structure that was passed in the preceding call to KeSaveFloatingPointState. |  |

## 반환값

KeRestoreFloatingPointState returns STATUS_SUCCESS.

## 출처

- Microsoft Learn: [KeRestoreFloatingPointState](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kerestorefloatingpointstate)
