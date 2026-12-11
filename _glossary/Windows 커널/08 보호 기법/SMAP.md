---
title: "SMAP"
ko: "수퍼바이저 모드 접근 방지"
kind: "mitigation"
aliases: ["Supervisor Mode Access Prevention"]
summary: "특권 모드에서 사용자 페이지에 대한 데이터 접근을 제한하는 프로세서 보호 기능이다."
defined_in: "프로세서 메모리 접근 보호"
related: ["[[SMEP]]"]
status: "draft"
---

## 어떻게 쓰이나

특권 모드에서 사용자 페이지에 대한 데이터 접근을 제한하는 프로세서 보호 기능이다.

## 헷갈리는 점

사용자 페이지의 명령 실행을 제한하는 SMEP와 보호 대상이 다르다.

## 확인 방법

수집 문헌 081번(「All I Want for Christmas is a CVE-2024-30085 Exploit」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-memory-manager).
