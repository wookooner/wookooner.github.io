---
title: "NDIS_FILTER_DRIVER_CHARACTERISTICS.DetachHandler"
ko: "필터 분리 함수 포인터"
kind: "field"
aliases: []
summary: "어댑터 스택에서 필터 모듈을 분리할 때 호출할 구현을 지정한다."
defined_in: "NDIS_FILTER_DRIVER_CHARACTERISTICS 구조체의 멤버"
related: ["[[NDIS_FILTER_DRIVER_CHARACTERISTICS]]"]
status: "draft"
---

## 어떻게 쓰이나

어댑터 스택에서 필터 모듈을 분리할 때 호출할 구현을 지정한다.

## 헷갈리는 점

등록 구조체의 이 필드에 쓰는 순간 분리가 실행되지는 않는다.

## 확인 방법

[_NDIS_FILTER_DRIVER_CHARACTERISTICS (ndis.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/ns-ndis-_ndis_filter_driver_characteristics)에서 구성원 표의 `DetachHandler` 표기를 확인한다.
