---
title: "IO_CSQ"
ko: "취소 안전 큐 인터페이스 구조체"
kind: "struct"
aliases: []
summary: "드라이버 큐와 I/O 관리자의 취소 처리 규약을 연결하는 콜백 정보 등을 보관한다."
defined_in: "Windows I/O 객체"
related: ["[[IRP]]"]
status: "draft"
---

## 어떻게 쓰이나

드라이버 큐와 I/O 관리자의 취소 처리 규약을 연결하는 콜백 정보 등을 보관한다.

## 헷갈리는 점

큐에 보관할 IRP 목록 자체를 대체하지 않는다.

## 확인 방법

[Cancel-Safe IRP Queues - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/cancel-safe-irp-queues)에서 `IO_CSQ` 표기를 확인한다.
