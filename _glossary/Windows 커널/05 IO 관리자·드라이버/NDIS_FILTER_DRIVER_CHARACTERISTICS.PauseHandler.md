---
title: "NDIS_FILTER_DRIVER_CHARACTERISTICS.PauseHandler"
ko: "필터 일시 중지 함수 포인터"
kind: "field"
aliases: []
summary: "모듈의 데이터 경로를 멈추는 이벤트를 어느 구현이 처리할지 지정한다."
defined_in: "NDIS_FILTER_DRIVER_CHARACTERISTICS 구조체의 멤버"
related: ["[[NDIS_FILTER_DRIVER_CHARACTERISTICS]]"]
status: "draft"
---

## 어떻게 쓰이나

모듈의 데이터 경로를 멈추는 이벤트를 어느 구현이 처리할지 지정한다.

## 헷갈리는 점

일시 중지 상태 자체를 보관하는 변수가 아니다.

## 확인 방법

[_NDIS_FILTER_DRIVER_CHARACTERISTICS (ndis.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/ns-ndis-_ndis_filter_driver_characteristics)에서 구성원 표의 `PauseHandler` 표기를 확인한다.
