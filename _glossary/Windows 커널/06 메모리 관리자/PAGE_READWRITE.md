---
title: "PAGE_READWRITE"
ko: "읽기·쓰기 페이지 보호"
kind: "constant"
aliases: []
summary: "페이지의 데이터 읽기와 쓰기를 허용하는 보호 속성이다."
defined_in: "Windows 가상 메모리 API"
related: ["[[Memory Manager]]"]
status: "draft"
---

## 어떻게 쓰이나

페이지의 데이터 읽기와 쓰기를 허용하는 보호 속성이다.

## 헷갈리는 점

읽기·쓰기 가능이 곧 실행 가능을 뜻하지 않는다.

## 확인 방법

수집 문헌 021번(「I/O Rings – When One I/O Operation is Not Enough」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-memory-manager).
