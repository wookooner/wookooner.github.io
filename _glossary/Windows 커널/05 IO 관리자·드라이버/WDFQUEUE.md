---
title: "WDFQUEUE"
ko: "WDF 큐 핸들"
kind: "type"
aliases: []
summary: "요청을 저장하고 드라이버에 전달하는 프레임워크 큐를 식별한다."
defined_in: "WDF 객체 모델"
related: ["[[WDF]]"]
status: "draft"
---

## 어떻게 쓰이나

요청을 저장하고 드라이버에 전달하는 프레임워크 큐를 식별한다.

## 헷갈리는 점

큐 생성 시 건네는 설정 구조체와 생성 결과로 받는 핸들은 다른 값이다.

## 확인 방법

[WdfIoQueueCreate function (wdfio.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfio/nf-wdfio-wdfioqueuecreate)에서 `WDFQUEUE` 표기를 확인한다.
