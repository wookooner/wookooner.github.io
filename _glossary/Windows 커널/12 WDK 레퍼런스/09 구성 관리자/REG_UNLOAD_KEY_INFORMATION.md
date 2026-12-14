---
title: "REG_UNLOAD_KEY_INFORMATION"
ko: "하이브 언로드 정보"
kind: struct
summary: "REG_UNLOAD_KEY_INFORMATION 구조체는 레지스트리 하이브가 언로드될 때 드라이버의 RegistryCallback 루틴이 사용할 수 있는 정보를 담는다."
defined_in: "wdm.h"
decl: wdm
module: "[[Configuration Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_reg_unload_key_information"
---

## 공식 설명

> The REG_UNLOAD_KEY_INFORMATION structure contains information that a driver's RegistryCallback routine can use when a registry hive is unloaded.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Available starting with Windows Vista. |

## 필드

- [[REG_UNLOAD_KEY_INFORMATION.Object|Object]] — 키 객체 포인터
- [[REG_UNLOAD_KEY_INFORMATION.UserEvent|UserEvent]] — 이벤트 객체
- [[REG_UNLOAD_KEY_INFORMATION.CallContext|CallContext]] — 호출 컨텍스트
- [[REG_UNLOAD_KEY_INFORMATION.ObjectContext|ObjectContext]] — 객체 컨텍스트
- [[REG_UNLOAD_KEY_INFORMATION.Reserved|Reserved]] — 예약 멤버

## 출처

- Microsoft Learn: [REG_UNLOAD_KEY_INFORMATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_reg_unload_key_information)
