---
title: "WdfDeviceInitSetPowerInrush"
ko: "기동 전류 제한 대상 표시"
kind: "function"
aliases: []
summary: "장치를 켤 때 큰 초기 전류가 필요하다는 사실을 프레임워크에 알린다."
defined_in: "WDF 장치·드라이버 API"
related: ["[[WDF]]"]
status: "draft"
---

## 어떻게 쓰이나

장치를 켤 때 큰 초기 전류가 필요하다는 사실을 프레임워크에 알린다.

## 헷갈리는 점

기동 전류에 관한 표시이며 장치 전원을 즉시 켜는 명령이 아니다.

## 확인 방법

[WdfFdoInitSetFilter function (wdffdo.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdffdo/nf-wdffdo-wdffdoinitsetfilter)에서 `WdfDeviceInitSetPowerInrush` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfdevice/nf-wdfdevice-wdfdeviceinitsetpowerinrush).
