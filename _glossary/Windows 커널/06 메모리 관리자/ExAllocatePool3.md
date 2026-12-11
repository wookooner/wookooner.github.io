---
title: "ExAllocatePool3"
ko: "확장 매개변수 기반 풀 할당"
kind: "function"
aliases: []
summary: "플래그·크기·태그에 추가 매개변수를 결합해 커널 풀 메모리를 할당한다."
defined_in: "Windows 메모리 지원"
related: ["[[RtlCopyMemory]]"]
status: "draft"
---

## 어떻게 쓰이나

플래그·크기·태그에 추가 매개변수를 결합해 커널 풀 메모리를 할당한다.

## 헷갈리는 점

ExAllocatePool2와 달리 추가 매개변수 배열과 개수를 받는다.

## 확인 방법

수집 문헌 009번(「Secure Pool Internals: Dynamic KDP Behind The Hood」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-memory-manager).
