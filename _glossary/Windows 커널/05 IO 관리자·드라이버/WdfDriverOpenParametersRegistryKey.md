---
title: "WdfDriverOpenParametersRegistryKey"
ko: "드라이버 설정 키 열기"
kind: "function"
aliases: []
summary: "프레임워크 드라이버의 Parameters 레지스트리 키를 열어 핸들을 얻는다."
defined_in: "WDF 장치·드라이버 API"
related: ["[[WDF]]"]
status: "draft"
---

## 어떻게 쓰이나

프레임워크 드라이버의 Parameters 레지스트리 키를 열어 핸들을 얻는다.

## 헷갈리는 점

함수 결과는 설정값 자체가 아니라 키를 참조하는 핸들이다.

## 확인 방법

[DriverEntry for WDF Drivers Routine - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/driverentry-for-kmdf-drivers)에서 `WdfDriverOpenParametersRegistryKey` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfdriver/nf-wdfdriver-wdfdriveropenparametersregistrykey).
