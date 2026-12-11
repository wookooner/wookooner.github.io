---
title: "IMiniportWaveRT"
ko: "WaveRT 미니포트 인터페이스"
kind: "component"
aliases: []
summary: "WaveRT 오디오 미니포트가 포트 쪽에 제공하는 어댑터 측 인터페이스다."
defined_in: "Windows 오디오 스택"
related: ["[[Device stack]]"]
status: "draft"
---

## 어떻게 쓰이나

WaveRT 오디오 미니포트가 포트 쪽에 제공하는 어댑터 측 인터페이스다.

## 헷갈리는 점

반대편의 포트 드라이버가 제공하는 IPortWaveRT와 구현 주체가 다르다.

## 확인 방법

[Introduction to Port Class - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/audio/introduction-to-port-class)에서 `IMiniportWaveRT` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/portcls/nn-portcls-iminiportwavert).
