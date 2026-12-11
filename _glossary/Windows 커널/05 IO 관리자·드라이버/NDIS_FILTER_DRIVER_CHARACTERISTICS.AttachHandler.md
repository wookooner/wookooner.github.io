---
title: "NDIS_FILTER_DRIVER_CHARACTERISTICS.AttachHandler"
ko: "필터 연결 함수 포인터"
kind: "field"
aliases: []
summary: "필터 모듈 연결 이벤트에 호출할 함수의 주소를 등록한다."
defined_in: "NDIS_FILTER_DRIVER_CHARACTERISTICS 구조체의 멤버"
related: ["[[NDIS_FILTER_DRIVER_CHARACTERISTICS]]"]
status: "draft"
---

## 어떻게 쓰이나

필터 모듈 연결 이벤트에 호출할 함수의 주소를 등록한다.

## 헷갈리는 점

연결된 어댑터 자체의 핸들이 아니다.

## 확인 방법

[_NDIS_FILTER_DRIVER_CHARACTERISTICS (ndis.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/ns-ndis-_ndis_filter_driver_characteristics)에서 구성원 표의 `AttachHandler` 표기를 확인한다.
