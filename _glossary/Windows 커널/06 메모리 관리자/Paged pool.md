---
title: "Paged pool"
ko: "페이지 가능 커널 풀"
kind: "concept"
aliases: ["페이지 풀"]
summary: "필요에 따라 내용이 물리 메모리 밖으로 나갈 수 있는 커널 풀이다."
defined_in: "Windows 메모리 관리자"
related: ["[[Memory Manager]]"]
status: "draft"
---

## 어떻게 쓰이나

필요에 따라 내용이 물리 메모리 밖으로 나갈 수 있는 커널 풀이다.

## 헷갈리는 점

페이지 폴트를 처리할 수 없는 높은 IRQL에서는 사용에 제약이 있다.

## 확인 방법

[Driver security checklist - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/driversecurity/driver-security-checklist)에서 `Paged pool` 표기를 확인한다.
