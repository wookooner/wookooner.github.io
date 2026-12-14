---
title: "REG_DELETE_VALUE_KEY_INFORMATION"
ko: "값 삭제 정보"
kind: struct
summary: "REG_DELETE_VALUE_KEY_INFORMATION 구조체는 레지스트리 키의 값이 삭제될 때 드라이버의 RegistryCallback 루틴이 사용할 수 있는 정보를 담는다."
defined_in: "wdm.h"
decl: wdm
module: "[[Configuration Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_reg_delete_value_key_information"
---

## 공식 설명

> The REG_DELETE_VALUE_KEY_INFORMATION structure contains information that a driver's RegistryCallback routine can use when a registry key's value is being deleted.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Available on Microsoft Windows XP and later versions of the Windows operating system. |

## 필드

- [[REG_DELETE_VALUE_KEY_INFORMATION.Object|Object]] — 키 객체 포인터
- [[REG_DELETE_VALUE_KEY_INFORMATION.ValueName|ValueName]] — 삭제할 값 이름
- [[REG_DELETE_VALUE_KEY_INFORMATION.CallContext|CallContext]] — 호출 컨텍스트
- [[REG_DELETE_VALUE_KEY_INFORMATION.ObjectContext|ObjectContext]] — 객체 컨텍스트
- [[REG_DELETE_VALUE_KEY_INFORMATION.Reserved|Reserved]] — 예약 멤버

## 출처

- Microsoft Learn: [REG_DELETE_VALUE_KEY_INFORMATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_reg_delete_value_key_information)
