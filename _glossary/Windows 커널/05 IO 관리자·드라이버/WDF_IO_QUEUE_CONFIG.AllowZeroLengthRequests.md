---
title: "WDF_IO_QUEUE_CONFIG.AllowZeroLengthRequests"
ko: "빈 읽기·쓰기 요청 전달 여부"
kind: "field"
aliases: []
summary: "버퍼 길이가 0인 읽기·쓰기 요청도 드라이버 콜백에 전달할지 결정한다."
defined_in: "WDF_IO_QUEUE_CONFIG 구조체의 멤버"
related: ["[[WDF_IO_QUEUE_CONFIG]]"]
status: "draft"
---

## 어떻게 쓰이나

버퍼 길이가 0인 읽기·쓰기 요청도 드라이버 콜백에 전달할지 결정한다.

## 헷갈리는 점

모든 종류의 제어 요청에 대한 길이 검사를 끄는 설정이 아니다.

## 확인 방법

[_WDF_IO_QUEUE_CONFIG (wdfio.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfio/ns-wdfio-_wdf_io_queue_config)에서 구성원 표의 `AllowZeroLengthRequests` 표기를 확인한다.
