---
title: "ExAllocatePoolWithTag"
ko: "태그를 붙이는 기존 풀 할당"
kind: "function"
aliases: []
summary: "풀 종류, 바이트 수, 태그를 받아 커널 풀을 할당하는 이전 세대 인터페이스다."
defined_in: "Windows 메모리 지원"
related: ["[[RtlCopyMemory]]"]
status: "draft"
---

## 어떻게 쓰이나

풀 종류, 바이트 수, 태그를 받아 커널 풀을 할당하는 이전 세대 인터페이스다.

## 헷갈리는 점

ExAllocatePool2와 이름만 다른 것이 아니다. 초기화 보장은 해당 API 규약을 확인한다.

## 확인 방법

수집 문헌 027번(「“Move aside, signature scanning!” Better kernel data discovery through lookaside lists」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-memory-manager).
