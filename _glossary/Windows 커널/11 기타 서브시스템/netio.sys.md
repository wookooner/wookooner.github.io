---
title: "netio.sys"
ko: "Windows 네트워크 I/O 지원 모듈"
kind: "file"
aliases: []
summary: "커널 네트워크 스택의 여러 구성요소가 사용하는 네트워크 I/O 기반 기능을 제공한다."
defined_in: "Windows 네트워크 스택"
related: ["[[NDIS]]"]
status: "draft"
---

## 어떻게 쓰이나

커널 네트워크 스택의 여러 구성요소가 사용하는 네트워크 I/O 기반 기능을 제공한다.

## 헷갈리는 점

특정 네트워크 어댑터의 제조사 미니포트가 아니다.

## 확인 방법

수집 문헌 027번(「“Move aside, signature scanning!” Better kernel data discovery through lookaside lists」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/ndis-filter-drivers).
