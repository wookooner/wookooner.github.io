---
title: "NET_BUFFER_LIST.Next"
ko: "다음 네트워크 버퍼 목록"
kind: "field"
aliases: []
summary: "여러 NET_BUFFER_LIST가 연결된 경우 다음 목록으로 이동하는 링크다."
defined_in: "NET_BUFFER_LIST 구조체의 멤버"
related: ["[[NET_BUFFER_LIST]]"]
status: "draft"
---

## 어떻게 쓰이나

여러 목록을 한꺼번에 넘겨받은 처리기에서는 Next를 따라 목록 사이를 이동한다. 지금 보고 있는 목록의 데이터 버퍼를 읽으려면 이 링크가 아니라 [[NET_BUFFER_LIST.FirstNetBuffer]]를 본다.

## 헷갈리는 점

한 목록 안의 첫 NET_BUFFER를 가리키는 FirstNetBuffer와 다르다.

## 확인 방법

[NET_BUFFER_LIST - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/nbl/ns-nbl-net_buffer_list)에서 구성원 표의 `Next` 표기를 확인한다.
