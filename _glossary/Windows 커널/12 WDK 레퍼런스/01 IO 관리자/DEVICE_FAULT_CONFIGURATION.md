---
title: "DEVICE_FAULT_CONFIGURATION"
ko: "장치 오류 구성"
kind: struct
summary: "이 구조체는 장치 오류 보고 상태를 설정하는 데 사용된다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_device_fault_configuration"
---

## 공식 설명

> This structure is used in setting the device fault reporting state

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Windows 10, version 1809. |

## 필드

- [[DEVICE_FAULT_CONFIGURATION.FaultHandler|FaultHandler]] — 장애 처리기
- [[DEVICE_FAULT_CONFIGURATION.FaultContext|FaultContext]] — 장애 컨텍스트

## 출처

- Microsoft Learn: [DEVICE_FAULT_CONFIGURATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_device_fault_configuration)
