---
title: "STATUS_CANCELLED"
ko: "요청 취소 완료 상태"
kind: "constant"
aliases: []
summary: "요청이 취소되었음을 보고하는 NTSTATUS 값이다."
defined_in: "NTSTATUS 반환 코드"
related: ["[[NTSTATUS]]"]
status: "draft"
---

## 어떻게 쓰이나

요청이 취소되었음을 보고하는 NTSTATUS 값이다.

## 헷갈리는 점

IRP의 취소 요청 플래그가 설정된 순간과 완료 상태가 보고된 순간은 다를 수 있다.

## 확인 방법

[Cancel-Safe IRP Queues - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/cancel-safe-irp-queues)에서 `STATUS_CANCELLED` 표기를 확인한다.
