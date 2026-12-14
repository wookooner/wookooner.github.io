---
title: "EXT_SET_PARAMETERS_V0"
ko: "타이머 설정 확장 매개변수"
kind: struct
aliases: ["PKT2_SET_PARAMETERS", "KT2_SET_PARAMETERS"]
summary: "EXT_SET_PARAMETERS 구조체는 ExSetTimer 루틴의 확장 매개변수 집합을 담는다."
defined_in: "wdm.h"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_ext_set_parameters_v0"
---

## 공식 설명

> The EXT_SET_PARAMETERS structure contains an extended set of parameters for the ExSetTimer routine.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Supported starting with Windows 8.1. |

## 필드

- [[EXT_SET_PARAMETERS_V0.Version|Version]] — 구조체 버전
- [[EXT_SET_PARAMETERS_V0.Reserved|Reserved]] — 예약됨(0)
- [[EXT_SET_PARAMETERS_V0.NoWakeTolerance|NoWakeTolerance]] — 깨우기 허용 시간

## 출처

- Microsoft Learn: [EXT_SET_PARAMETERS_V0](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_ext_set_parameters_v0)
