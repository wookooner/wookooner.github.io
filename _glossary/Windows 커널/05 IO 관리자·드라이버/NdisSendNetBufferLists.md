---
title: "NdisSendNetBufferLists"
ko: "프로토콜에서 송신 요청"
kind: "function"
aliases: []
summary: "프로토콜 드라이버가 바인딩을 통해 버퍼 목록을 송신한다."
defined_in: "NDIS 네트워크 API"
related: ["[[NET_BUFFER_LIST]]"]
status: "draft"
---

## 어떻게 쓰이나

프로토콜 드라이버가 바인딩을 통해 버퍼 목록을 송신한다.

## 헷갈리는 점

필터 모듈용 NdisFSendNetBufferLists와 호출 주체가 다르다.

## 확인 방법

[NET_BUFFER_LIST - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/nbl/ns-nbl-net_buffer_list)에서 `NdisSendNetBufferLists` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndissendnetbufferlists).
