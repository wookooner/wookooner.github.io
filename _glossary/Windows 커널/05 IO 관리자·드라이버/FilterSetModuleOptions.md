---
title: "FilterSetModuleOptions"
ko: "모듈별 옵션 설정"
kind: "function"
decl: driver_impl
aliases: []
summary: "NDIS가 특정 필터 모듈의 선택적 처리 방식을 설정하도록 호출한다."
defined_in: "드라이버가 구현 · 함수 형식 FILTER_SET_MODULE_OPTIONS (ndis.h)"
related: ["[[NDIS_FILTER_DRIVER_CHARACTERISTICS]]"]
status: "draft"
---

## 어떻게 쓰이나

NDIS가 특정 필터 모듈의 선택적 처리 방식을 설정하도록 호출한다.

## 헷갈리는 점

필터 드라이버 전체의 등록 시점 옵션과 단위가 다르다.

## 확인 방법

[_NDIS_FILTER_DRIVER_CHARACTERISTICS (ndis.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/ns-ndis-_ndis_filter_driver_characteristics)에서 `FilterSetModuleOptions` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-filter_set_module_options).
