---
title: "FilterPause"
ko: "필터 모듈 일시 중지"
kind: "function"
decl: driver_impl
aliases: []
summary: "NDIS가 모듈의 데이터 경로를 잠시 멈추기 위해 호출한다."
defined_in: "드라이버가 구현 · 함수 형식 FILTER_PAUSE (ndis.h)"
related: ["[[NDIS_FILTER_DRIVER_CHARACTERISTICS]]"]
status: "draft"
---

## 어떻게 쓰이나

NDIS가 모듈의 데이터 경로를 잠시 멈추기 위해 호출한다.

## 헷갈리는 점

연결을 해제하는 FilterDetach와 달리 모듈은 다시 실행될 수 있다.

## 확인 방법

[Filter Module States and Operations - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/filter-module-states-and-operations)에서 `FilterPause` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-filter_pause).
