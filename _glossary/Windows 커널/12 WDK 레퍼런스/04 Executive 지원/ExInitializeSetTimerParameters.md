---
title: "ExInitializeSetTimerParameters"
ko: "타이머 설정 매개변수 초기화"
kind: function
summary: "ExInitializeSetTimerParameters 루틴은 EXT_SET_PARAMETERS 구조체를 초기화한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exinitializesettimerparameters"
---

## 공식 설명

> The ExInitializeSetTimerParameters routine initializes an EXT_SET_PARAMETERS structure.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 최소 지원 | Available starting with Windows 8.1. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Parameters` | out | A pointer to the EXT_SET_PARAMETER structure that is to be initialized. |  |

## 출처

- Microsoft Learn: [ExInitializeSetTimerParameters](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exinitializesettimerparameters)
