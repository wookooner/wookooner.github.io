---
title: "KeConvertAuxiliaryCounterToPerformanceCounter"
ko: "보조 카운터를 성능 카운터로 변환"
kind: function
summary: "KeConvertAuxiliaryCounterToPerformanceCounter 루틴은 지정한 보조 카운터 값을 성능 카운터 값으로 변환한다."
defined_in: "wdm.h · Hal.dll"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keconvertauxiliarycountertoperformancecounter"
---

## 공식 설명

> The KeConvertAuxiliaryCounterToPerformanceCounter routine converts the specified auxiliary counter value into a performance counter value.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | Ntoskrnl.lib · Hal.dll |
| 최소 지원 | Available starting with Windows 10. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `AuxiliaryCounterValue` | in | The auxiliary counter value to convert. |  |
| `PerformanceCounterValue` | out | A pointer to the variable that contains the converted performance counter value. |  |
| `ConversionError` | out, optional | A pointer to a variable that contains the estimated conversion error in units of nanosecond. |  |

## 반환값

KeConvertAuxiliaryCounterToPerformanceCounter can return one of the following: Return code Description STATUS_SUCCESS The conversion succeeded.

## 출처

- Microsoft Learn: [KeConvertAuxiliaryCounterToPerformanceCounter](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keconvertauxiliarycountertoperformancecounter)
