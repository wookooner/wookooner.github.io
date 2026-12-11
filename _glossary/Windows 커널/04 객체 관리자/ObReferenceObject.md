---
title: "ObReferenceObject"
ko: "객체 포인터 참조 추가"
kind: "function"
aliases: []
summary: "이미 유효한 객체에 대해 포인터 참조 수를 늘린다."
defined_in: "Windows 객체 수명"
related: ["[[Reference count]]"]
status: "draft"
---

## 어떻게 쓰이나

이미 유효한 객체에 대해 포인터 참조 수를 늘린다.

## 헷갈리는 점

프로세스의 핸들 테이블에 새 핸들을 추가하는 작업이 아니다.

## 확인 방법

수집 문헌 130번(「Windows Kernel Reference Count Vulnerabilities – Case Study」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-object-manager).
