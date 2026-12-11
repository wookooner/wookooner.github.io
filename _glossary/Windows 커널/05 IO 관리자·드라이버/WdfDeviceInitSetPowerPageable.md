---
title: "WdfDeviceInitSetPowerPageable"
ko: "전원 처리 코드의 페이징 가능성 표시"
kind: "function"
aliases: []
summary: "장치의 전원 전환 처리 경로가 페이징 가능한 코드 사용을 지원함을 설정한다."
defined_in: "WDF 장치·드라이버 API"
related: ["[[WDF]]"]
status: "draft"
---

## 어떻게 쓰이나

장치의 전원 전환 처리 경로가 페이징 가능한 코드 사용을 지원함을 설정한다.

## 헷갈리는 점

장치의 모든 버퍼가 페이지 풀에 있다는 뜻은 아니다.

## 확인 방법

[WdfFdoInitSetFilter function (wdffdo.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdffdo/nf-wdffdo-wdffdoinitsetfilter)에서 `WdfDeviceInitSetPowerPageable` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfdevice/nf-wdfdevice-wdfdeviceinitsetpowerpageable).
