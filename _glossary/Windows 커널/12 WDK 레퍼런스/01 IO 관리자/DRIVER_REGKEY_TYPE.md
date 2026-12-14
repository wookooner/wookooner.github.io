---
title: "DRIVER_REGKEY_TYPE"
ko: "드라이버 레지스트리 키 유형"
kind: type
summary: "DRIVER_REGKEY_TYPE 열거형에 대해 더 알아보는 항목이다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[IoOpenDriverRegistryKey]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ne-wdm-driver_regkey_type"
---

## 공식 설명

> Learn more about: DRIVER_REGKEY_TYPE enumeration

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Windows 10, version 1803 |

## 값

- [[DRIVER_REGKEY_TYPE.DriverRegKeyParameters|DriverRegKeyParameters]] — 드라이버 매개변수 키
- [[DRIVER_REGKEY_TYPE.DriverRegKeyPersistentState|DriverRegKeyPersistentState]] — 영속 상태 키
- [[DRIVER_REGKEY_TYPE.DriverRegKeySharedPersistentState|DriverRegKeySharedPersistentState]] — 공유 영속 상태 키

## 출처

- Microsoft Learn: [DRIVER_REGKEY_TYPE](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ne-wdm-driver_regkey_type)
