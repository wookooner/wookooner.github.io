---
title: "RtlZeroMemory"
ko: "메모리 범위 0 채우기"
kind: "function"
aliases: []
summary: "지정한 바이트 범위를 0으로 초기화한다."
defined_in: "Windows 메모리 지원"
related: ["[[RtlCopyMemory]]"]
status: "draft"
---

## 어떻게 쓰이나

지정한 바이트 범위를 0으로 초기화한다.

## 헷갈리는 점

데이터를 지우는 일과 버퍼의 소유권을 반환하는 일은 다르다.

## 확인 방법

수집 문헌 093번(「Escalating a Windows driver registry bug to a kernel write primitive」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-memory-manager).
