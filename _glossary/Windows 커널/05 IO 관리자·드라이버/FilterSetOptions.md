---
title: "FilterSetOptions"
ko: "필터 드라이버 옵션 설정"
kind: "function"
decl: driver_impl
aliases: []
summary: "NDIS 등록 과정에서 필터 드라이버가 선택적 서비스를 설정하는 콜백이다."
defined_in: "드라이버가 구현 · 함수 형식 FILTER_SET_OPTIONS (ndis.h)"
related: ["[[NDIS_FILTER_DRIVER_CHARACTERISTICS]]"]
status: "draft"
---

## 어떻게 쓰이나

NDIS 등록 과정에서 필터 드라이버가 선택적 서비스를 설정하는 콜백이다.

## 헷갈리는 점

어댑터마다 존재하는 모듈의 상태 변경 콜백이 아니다.

## 확인 방법

[_NDIS_FILTER_DRIVER_CHARACTERISTICS (ndis.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/ns-ndis-_ndis_filter_driver_characteristics)에서 `FilterSetOptions` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-set_options).
