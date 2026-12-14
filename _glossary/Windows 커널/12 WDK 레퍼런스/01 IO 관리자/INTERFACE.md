---
title: "INTERFACE"
ko: "드라이버 내보내기 인터페이스"
kind: struct
summary: "_INTERFACE 구조체(wdm.h)는 다른 드라이버가 사용할 수 있도록 드라이버가 내보내는 인터페이스를 설명한다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_interface"
---

## 공식 설명

> The _INTERFACE structure (wdm.h) describes an interface that is exported by a driver for use by other drivers.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 필드

- [[INTERFACE.Size|Size]] — 인터페이스 구조체 크기
- [[INTERFACE.Version|Version]] — 인터페이스 버전
- [[INTERFACE.Context|Context]] — 인터페이스 컨텍스트
- [[INTERFACE.InterfaceReference|InterfaceReference]] — 참조 증가 루틴
- [[INTERFACE.InterfaceDereference|InterfaceDereference]] — 참조 감소 루틴

## 출처

- Microsoft Learn: [INTERFACE](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_interface)
