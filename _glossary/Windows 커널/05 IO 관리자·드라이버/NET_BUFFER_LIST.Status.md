---
title: "NET_BUFFER_LIST.Status"
ko: "네트워크 목록 처리 상태"
kind: "field"
aliases: []
summary: "작업 문맥에 따라 해당 버퍼 목록의 처리 결과를 보관한다."
defined_in: "NET_BUFFER_LIST 구조체의 멤버"
related: ["[[NET_BUFFER_LIST]]"]
status: "draft"
---

## 어떻게 쓰이나

작업 문맥에 따라 해당 버퍼 목록의 처리 결과를 보관한다.

## 헷갈리는 점

상태 값과 전송한 바이트 수를 혼동하지 않는다.

## 확인 방법

[NET_BUFFER_LIST - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/nbl/ns-nbl-net_buffer_list)에서 구성원 표의 `Status` 표기를 확인한다.
