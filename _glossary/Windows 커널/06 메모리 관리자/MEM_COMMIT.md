---
title: "MEM_COMMIT"
ko: "가상 메모리 커밋"
kind: "constant"
aliases: []
summary: "지정한 가상 페이지의 커밋을 요청해 사용에 필요한 저장 자원을 보장받는다."
defined_in: "Windows 가상 메모리 API"
related: ["[[Memory Manager]]"]
status: "draft"
---

## 어떻게 쓰이나

지정한 가상 페이지의 커밋을 요청해 사용에 필요한 저장 자원을 보장받는다.

## 헷갈리는 점

즉시 모든 페이지가 물리 RAM에 상주한다는 뜻은 아니다.

## 확인 방법

수집 문헌 018번(「An Exercise in Dynamic Analysis」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-memory-manager).
