---
title: "PAGE_NOACCESS"
ko: "접근 불가 페이지 보호"
kind: "constant"
aliases: []
summary: "범위에 대한 접근을 허용하지 않는 페이지 보호 속성이다."
defined_in: "Windows 가상 메모리 API"
related: ["[[Memory Manager]]"]
status: "draft"
---

## 어떻게 쓰이나

범위에 대한 접근을 허용하지 않는 페이지 보호 속성이다.

## 헷갈리는 점

가상 주소 범위가 예약되지 않았다는 뜻은 아니다.

## 확인 방법

수집 문헌 053번(「The Windows Registry Adventure #6: Kernel-mode objects」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-memory-manager).
