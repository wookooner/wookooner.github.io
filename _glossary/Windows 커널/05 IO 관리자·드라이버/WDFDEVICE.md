---
title: "WDFDEVICE"
ko: "WDF 장치 핸들"
kind: "type"
aliases: []
summary: "프레임워크 장치 객체를 드라이버가 참조할 때 사용한다."
defined_in: "WDF 객체 모델"
related: ["[[WDF]]"]
status: "draft"
---

## 어떻게 쓰이나

프레임워크 장치 객체를 드라이버가 참조할 때 사용한다.

## 헷갈리는 점

하나의 드라이버가 여러 장치를 만들 수 있으므로 WDFDRIVER와 수명이 다르다.

## 확인 방법

[WdfIoQueueCreate function (wdfio.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfio/nf-wdfio-wdfioqueuecreate)에서 `WDFDEVICE` 표기를 확인한다.
