---
title: "WdfDeviceInitSetIoType"
ko: "장치 I/O 버퍼 접근 방식 지정"
kind: "function"
aliases: []
summary: "장치 초기화 시 읽기·쓰기 요청의 버퍼를 어떤 방식으로 다룰지 정한다."
defined_in: "WDF 장치·드라이버 API"
related: ["[[WDF]]"]
status: "draft"
---

## 어떻게 쓰이나

장치 초기화 시 읽기·쓰기 요청의 버퍼를 어떤 방식으로 다룰지 정한다.

## 헷갈리는 점

IOCTL별 버퍼 전달 방법까지 이 설정에서 일괄 선택하지 않는다.

## 확인 방법

[WdfFdoInitSetFilter function (wdffdo.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdffdo/nf-wdffdo-wdffdoinitsetfilter)에서 `WdfDeviceInitSetIoType` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfdevice/nf-wdfdevice-wdfdeviceinitsetiotype).
