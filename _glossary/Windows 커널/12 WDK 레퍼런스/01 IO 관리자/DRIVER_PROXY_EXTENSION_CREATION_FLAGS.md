---
title: "DRIVER_PROXY_EXTENSION_CREATION_FLAGS"
ko: "DriverProxy 확장 생성 플래그"
kind: struct
summary: "DriverProxy 확장 생성을 구성하기 위한 플래그를 담는다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[IoCreateDriverProxyExtension]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-driver_proxy_extension_creation_flags"
---

## 공식 설명

> Contains flags for configuring DriverProxy extension creation.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 필드

- [[DRIVER_PROXY_EXTENSION_CREATION_FLAGS.AsUlong|AsUlong]] — 전체 생성 플래그
- [[DRIVER_PROXY_EXTENSION_CREATION_FLAGS.ReservedZero|ReservedZero]] — 예약됨(0)

## 출처

- Microsoft Learn: [DRIVER_PROXY_EXTENSION_CREATION_FLAGS](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-driver_proxy_extension_creation_flags)
