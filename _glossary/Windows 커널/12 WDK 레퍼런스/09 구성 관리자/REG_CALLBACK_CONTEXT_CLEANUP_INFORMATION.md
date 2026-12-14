---
title: "REG_CALLBACK_CONTEXT_CLEANUP_INFORMATION"
ko: "콜백 컨텍스트 정리 정보"
kind: struct
summary: "REG_CALLBACK_CONTEXT_CLEANUP_INFORMATION 구조체는 드라이버의 RegistryCallback 루틴이 레지스트리 객체에 연결된 컨텍스트를 위해 드라이버가 이전에 할당한 리소스를 해제하는 데 사용할 수 있는 정보를 담는다."
defined_in: "wdm.h"
decl: wdm
module: "[[Configuration Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_reg_callback_context_cleanup_information"
---

## 공식 설명

> The REG_CALLBACK_CONTEXT_CLEANUP_INFORMATION structure contains information that a driver's RegistryCallback routine can use to free resources that the driver previously allocated for the context that is associated with a registry object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Available starting with Windows Vista. |

## 필드

- [[REG_CALLBACK_CONTEXT_CLEANUP_INFORMATION.Object|Object]] — 키 객체 포인터
- [[REG_CALLBACK_CONTEXT_CLEANUP_INFORMATION.ObjectContext|ObjectContext]] — 객체 컨텍스트
- [[REG_CALLBACK_CONTEXT_CLEANUP_INFORMATION.Reserved|Reserved]] — 예약 멤버

## 출처

- Microsoft Learn: [REG_CALLBACK_CONTEXT_CLEANUP_INFORMATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_reg_callback_context_cleanup_information)
