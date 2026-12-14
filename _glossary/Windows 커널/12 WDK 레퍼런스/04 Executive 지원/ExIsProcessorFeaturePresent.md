---
title: "ExIsProcessorFeaturePresent"
ko: "프로세서 기능 존재 확인"
kind: function
summary: "ExIsProcessorFeaturePresent 루틴은 지정한 프로세서 기능이 존재하는지 질의한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exisprocessorfeaturepresent"
---

## 공식 설명

> The ExIsProcessorFeaturePresent routine queries for the existence of a specified processor feature.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ProcessorFeature` | in | Specifies one of the following constant values: #### PF_FLOATING_POINT_PRECISION_ERRATA The processor has the Pentium floating-point divide bug. #### PF_FLOATING_POINT_EMULATED The processor does not have… |  |

## 반환값

ExIsProcessorFeaturePresent returns TRUE if the specified processor feature is present; otherwise, it returns FALSE.

## 출처

- Microsoft Learn: [ExIsProcessorFeaturePresent](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exisprocessorfeaturepresent)
