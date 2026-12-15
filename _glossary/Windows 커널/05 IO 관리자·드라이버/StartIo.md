---
title: "StartIo"
ko: "패킷 기반 드라이버 처리 루틴"
kind: "function"
decl: driver_impl
aliases: []
summary: "I/O 관리자가 장치 큐의 요청 처리를 시작할 때 호출하는 드라이버 루틴이다."
defined_in: "드라이버가 구현 · 함수 형식 DRIVER_STARTIO (wdm.h)"
related: ["[[DRIVER_STARTIO]]", "[[IRP]]"]
status: "draft"
edges: ["함수 형식 [[DRIVER_STARTIO]]"]
---

## 어떻게 쓰이나

I/O 관리자가 장치 큐의 요청 처리를 시작할 때 호출하는 드라이버 루틴이다.

## 헷갈리는 점

네트워크 프로토콜 전용 콜백이 아니다.

## 확인 방법

[DEVICE_OBJECT (wdm.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_device_object)에서 `StartIo` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nc-wdm-driver_startio).
