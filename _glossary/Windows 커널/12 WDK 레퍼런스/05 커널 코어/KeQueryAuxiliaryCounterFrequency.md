---
title: "KeQueryAuxiliaryCounterFrequency"
ko: "보조 카운터 주파수 반환"
kind: function
summary: "KeQueryAuxiliaryCounterFrequency 루틴은 보조 카운터의 주파수를 Hz 단위로 반환한다."
defined_in: "wdm.h · Hal.dll"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequeryauxiliarycounterfrequency"
---

## 공식 설명

> The KeQueryAuxiliaryCounterFrequency routine returns frequency of the auxiliary counter in units of Hz.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | Ntoskrnl.lib · Hal.dll |
| 최소 지원 | Available starting with Windows 10. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `AuxiliaryCounterFrequency` | out, optional | A pointer to a variable to which KeQueryAuxiliaryCounterFrequency writes the auxiliary counter frequency, in ticks per second. |  |

## 반환값

KeQueryAuxiliaryCounterFrequency can return one of the following: Return code Description STATUS_SUCCESS The query succeeded.

## 출처

- Microsoft Learn: [KeQueryAuxiliaryCounterFrequency](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequeryauxiliarycounterfrequency)
