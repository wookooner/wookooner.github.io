---
title: "DMA"
ko: "직접 메모리 접근"
kind: "concept"
aliases: ["Direct memory access"]
summary: "장치가 전송할 바이트마다 CPU의 복사 명령을 거치지 않고 메모리와 데이터를 주고받는 방식이다."
defined_in: "Windows 가상화·부팅 보안"
related: ["[[VBS]]"]
status: "draft"
---

## 어떻게 쓰이나

장치가 전송할 바이트마다 CPU의 복사 명령을 거치지 않고 메모리와 데이터를 주고받는 방식이다.

## 헷갈리는 점

드라이버가 사용하는 CPU 가상 주소를 그대로 장치에 전달해도 된다는 뜻은 아니다.

## 확인 방법

[Introduction to Port Class - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/audio/introduction-to-port-class)에서 `DMA` 표기를 확인한다.
