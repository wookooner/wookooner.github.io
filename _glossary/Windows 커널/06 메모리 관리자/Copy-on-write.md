---
title: "Copy-on-write"
ko: "쓰기 시 복사"
kind: "concept"
aliases: ["Copy on write"]
summary: "여러 매핑이 페이지를 공유하다가 쓰기가 발생하면 쓰는 쪽에 별도 사본을 제공하는 방식이다."
defined_in: "가상 메모리·CPU"
related: ["[[Memory Manager]]"]
status: "draft"
---

## 어떻게 쓰이나

여러 매핑이 페이지를 공유하다가 쓰기가 발생하면 쓰는 쪽에 별도 사본을 제공하는 방식이다.

## 헷갈리는 점

처음 매핑하는 순간 모든 페이지를 복제하는 방식과 다르다.

## 확인 방법

[Windows Kernel-Mode Memory Manager - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-memory-manager)에서 `Copy-on-write` 표기를 확인한다.
