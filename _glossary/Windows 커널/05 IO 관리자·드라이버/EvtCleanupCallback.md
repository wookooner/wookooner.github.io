---
title: "EvtCleanupCallback"
ko: "객체 정리 콜백"
kind: "function"
decl: driver_impl
aliases: []
summary: "프레임워크 객체 삭제 과정에서 드라이버가 부가 자원이나 참조를 정리할 기회를 준다."
defined_in: "드라이버가 구현 · 함수 형식 EVT_WDF_OBJECT_CONTEXT_CLEANUP (wdfobject.h)"
related: ["[[WDF_IO_QUEUE_CONFIG]]"]
status: "draft"
---

## 어떻게 쓰이나

프레임워크 객체 삭제 과정에서 드라이버가 부가 자원이나 참조를 정리할 기회를 준다.

## 헷갈리는 점

객체 메모리의 최종 파괴를 알리는 EvtDestroyCallback과 시점이 다르다.

## 확인 방법

[DriverEntry for WDF Drivers Routine - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/driverentry-for-kmdf-drivers)에서 `EvtCleanupCallback` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfobject/nc-wdfobject-evt_wdf_object_context_cleanup).
