---
title: "EXT_DELETE_PARAMETERS"
ko: "타이머 삭제 확장 매개변수"
kind: struct
summary: "EXT_DELETE_PARAMETERS 구조체는 ExDeleteTimer 루틴의 확장 매개변수 집합을 담는다."
defined_in: "wdm.h"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_ext_delete_parameters"
---

## 공식 설명

> The EXT_DELETE_PARAMETERS structure contains an extended set of parameters for the ExDeleteTimer routine.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Supported starting with Windows 8.1. |

## 필드

- [[EXT_DELETE_PARAMETERS.Version|Version]] — 구조체 버전
- [[EXT_DELETE_PARAMETERS.Reserved|Reserved]] — 예약됨(0)
- [[EXT_DELETE_PARAMETERS.DeleteCallback|DeleteCallback]] — 삭제 콜백
- [[EXT_DELETE_PARAMETERS.DeleteContext|DeleteContext]] — 삭제 콜백 컨텍스트

## 출처

- Microsoft Learn: [EXT_DELETE_PARAMETERS](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_ext_delete_parameters)
