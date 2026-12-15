---
title: "FilterRestart"
ko: "필터 모듈 재시작"
kind: "function"
decl: driver_impl
aliases: []
summary: "일시 중지된 모듈이 송수신을 다시 처리할 준비를 하게 한다."
defined_in: "드라이버가 구현 · 함수 형식 FILTER_RESTART (ndis.h)"
related: ["[[NDIS_FILTER_DRIVER_CHARACTERISTICS]]"]
status: "draft"
---

## 어떻게 쓰이나

일시 중지된 모듈이 송수신을 다시 처리할 준비를 하게 한다.

## 헷갈리는 점

OS 재부팅이나 드라이버 재설치를 뜻하지 않는다.

## 확인 방법

[Filter Module States and Operations - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/filter-module-states-and-operations)에서 `FilterRestart` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-miniport_restart).
