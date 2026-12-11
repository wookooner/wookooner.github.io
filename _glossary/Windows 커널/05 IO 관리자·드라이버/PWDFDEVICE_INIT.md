---
title: "PWDFDEVICE_INIT"
ko: "장치 초기화 정보 포인터"
kind: "type"
aliases: []
summary: "장치 생성 전에 구성할 초기화 정보를 드라이버에 전달하는 포인터 형식이다."
defined_in: "Echo KMDF 샘플 · 큐와 타이머"
related: ["[[Echo QUEUE_CONTEXT]]"]
status: "draft"
---

## 어떻게 쓰이나

장치 생성 전에 구성할 초기화 정보를 드라이버에 전달하는 포인터 형식이다.

## 헷갈리는 점

장치 생성이 성공한 뒤 사용하는 WDFDEVICE 핸들이 아니다.

## 확인 방법

[WdfFdoInitSetFilter function (wdffdo.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdffdo/nf-wdffdo-wdffdoinitsetfilter)에서 `PWDFDEVICE_INIT` 표기를 확인한다.
