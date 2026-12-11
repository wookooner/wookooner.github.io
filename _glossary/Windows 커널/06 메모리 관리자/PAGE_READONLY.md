---
title: "PAGE_READONLY"
ko: "읽기 전용 페이지 보호"
kind: "constant"
aliases: []
summary: "매핑된 페이지에 대한 읽기를 허용하고 쓰기를 허용하지 않는 보호 속성이다."
defined_in: "Windows 가상 메모리 API"
related: ["[[Memory Manager]]"]
status: "draft"
---

## 어떻게 쓰이나

매핑된 페이지에 대한 읽기를 허용하고 쓰기를 허용하지 않는 보호 속성이다.

## 헷갈리는 점

파일을 읽기 전용으로 열었는지와 페이지의 현재 보호 속성은 다른 층위다.

## 확인 방법

수집 문헌 018번(「An Exercise in Dynamic Analysis」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-memory-manager).
