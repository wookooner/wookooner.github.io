---
title: "NDIS_FILTER_DRIVER_CHARACTERISTICS.RestartHandler"
ko: "필터 재시작 함수 포인터"
kind: "field"
aliases: []
summary: "모듈 재시작 이벤트를 받을 처리기를 지정한다."
defined_in: "NDIS_FILTER_DRIVER_CHARACTERISTICS 구조체의 멤버"
related: ["[[NDIS_FILTER_DRIVER_CHARACTERISTICS]]"]
status: "draft"
---

## 어떻게 쓰이나

모듈 재시작 이벤트를 받을 처리기를 지정한다.

## 헷갈리는 점

NDIS 필터 전체를 다시 등록하는 API가 아니다.

## 확인 방법

[_NDIS_FILTER_DRIVER_CHARACTERISTICS (ndis.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/ns-ndis-_ndis_filter_driver_characteristics)에서 구성원 표의 `RestartHandler` 표기를 확인한다.
