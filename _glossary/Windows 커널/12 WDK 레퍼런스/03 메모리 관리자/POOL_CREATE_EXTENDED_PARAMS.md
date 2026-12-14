---
title: "POOL_CREATE_EXTENDED_PARAMS"
ko: "풀 생성 확장 매개변수 집합"
kind: struct
summary: "POOL_CREATE_EXTENDED_PARAMS 구조체를 정의한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Memory Manager]]"
related: ["[[ExCreatePool]]", "[[ExDestroyPool]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-pool_create_extended_params"
---

## 공식 설명

> Defines the POOL_CREATE_EXTENDED_PARAMS structure.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 필드

- [[POOL_CREATE_EXTENDED_PARAMS.Version|Version]] — 구조체 버전
- [[POOL_CREATE_EXTENDED_PARAMS.ParameterCount|ParameterCount]] — 매개변수 수
- [[POOL_CREATE_EXTENDED_PARAMS.Parameters|Parameters]] — 추가 생성 매개변수 배열

## 출처

- Microsoft Learn: [POOL_CREATE_EXTENDED_PARAMS](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-pool_create_extended_params)
