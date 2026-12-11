---
title: "WDF_IO_QUEUE_CONFIG.PowerManaged"
ko: "큐의 전원 관리 선택"
kind: "field"
aliases: []
summary: "프레임워크가 장치 전원 상태에 맞춰 큐를 관리할지 WDF_TRI_STATE로 표현한다."
defined_in: "WDF_IO_QUEUE_CONFIG 구조체의 멤버"
related: ["[[WDF_IO_QUEUE_CONFIG]]"]
status: "draft"
---

## 어떻게 쓰이나

프레임워크가 장치 전원 상태에 맞춰 큐를 관리할지 WDF_TRI_STATE로 표현한다.

## 헷갈리는 점

기본 선택을 따르는 값과 명시적으로 전원 관리를 끄는 값은 다르다.

## 확인 방법

[_WDF_IO_QUEUE_CONFIG (wdfio.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfio/ns-wdfio-_wdf_io_queue_config)에서 구성원 표의 `PowerManaged` 표기를 확인한다.
