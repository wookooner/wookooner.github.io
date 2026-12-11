---
title: "NdisGetVersion"
ko: "NDIS 런타임 버전 조회"
kind: "function"
aliases: []
summary: "실행 환경에서 NDIS 라이브러리가 제공하는 버전을 반환한다."
defined_in: "NDIS 네트워크 API"
related: ["[[NET_BUFFER_LIST]]"]
status: "draft"
---

## 어떻게 쓰이나

실행 환경에서 NDIS 라이브러리가 제공하는 버전을 반환한다.

## 헷갈리는 점

필터 드라이버 자체의 배포 버전과 구분한다.

## 확인 방법

[NET_BUFFER_LIST - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/nbl/ns-nbl-net_buffer_list)에서 `NdisGetVersion` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndisgetversion).
