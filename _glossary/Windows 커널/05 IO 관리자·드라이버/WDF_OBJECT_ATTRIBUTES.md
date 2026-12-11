---
title: "WDF_OBJECT_ATTRIBUTES"
ko: "WDF 객체 속성"
kind: "struct"
aliases: []
summary: "부모 객체, 컨텍스트, 정리 콜백 등 프레임워크 객체에 적용할 속성을 묶는다."
defined_in: "WDF 초기화"
related: ["[[WdfDriverCreate]]"]
status: "draft"
---

## 어떻게 쓰이나

부모 객체, 컨텍스트, 정리 콜백 등 프레임워크 객체에 적용할 속성을 묶는다.

## 헷갈리는 점

요청 처리기를 고르는 큐 설정과는 별도 인수다.

## 확인 방법

[DriverEntry for WDF Drivers Routine - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/driverentry-for-kmdf-drivers)에서 `WDF_OBJECT_ATTRIBUTES` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfobject/ns-wdfobject-_wdf_object_attributes).
