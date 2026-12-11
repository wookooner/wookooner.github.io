---
title: "NDIS miniport driver"
ko: "네트워크 미니포트 드라이버"
kind: "component"
aliases: []
summary: "NDIS 쪽에 네트워크 어댑터의 송수신·제어 동작을 제공하는 드라이버다."
defined_in: "NDIS 네트워크 스택"
related: ["[[NDIS_FILTER_DRIVER_CHARACTERISTICS]]"]
status: "draft"
---

## 어떻게 쓰이나

NDIS 쪽에 네트워크 어댑터의 송수신·제어 동작을 제공하는 드라이버다.

## 헷갈리는 점

필터 모듈처럼 기존 경로 중간에 붙는 역할과 다르다. 여기서는 네트워크 문맥이다.

## 확인 방법

[Introduction to Port Class - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/audio/introduction-to-port-class)에서 `Miniport driver` 표기를 확인한다.
