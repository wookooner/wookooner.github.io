---
title: "ERESOURCE"
ko: "공유·배타 실행 자원"
kind: "struct"
aliases: []
summary: "여러 공유 소유자 또는 단일 배타 소유자를 허용하는 커널 동기화 자원이다."
defined_in: "Windows 커널 동기화"
related: ["[[Executive]]"]
status: "draft"
---

## 어떻게 쓰이나

여러 공유 소유자 또는 단일 배타 소유자를 허용하는 커널 동기화 자원이다.

## 헷갈리는 점

짧은 구간을 바쁜 대기로 보호하는 스핀 잠금이 아니다.

## 확인 방법

수집 문헌 019번(「My Blind Date with CVE-2025-29824」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-object-manager).
