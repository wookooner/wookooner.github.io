---
title: "Nonpaged pool"
ko: "비페이지 커널 풀"
kind: "concept"
aliases: ["Non-paged pool", "비페이지 풀"]
summary: "할당된 동안 물리 메모리에 상주하도록 유지되는 커널 풀이다."
defined_in: "Windows 메모리 관리자"
related: ["[[Memory Manager]]"]
status: "draft"
---

## 어떻게 쓰이나

할당된 동안 물리 메모리에 상주하도록 유지되는 커널 풀이다.

## 헷갈리는 점

상주한다는 보장과 물리적으로 한 덩어리라는 보장은 다르다.

## 확인 방법

[Driver security checklist - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/driversecurity/driver-security-checklist)에서 `Non-paged pool` 표기를 확인한다.
