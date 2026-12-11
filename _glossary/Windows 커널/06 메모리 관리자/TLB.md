---
title: "TLB"
ko: "주소 변환 캐시"
kind: "concept"
aliases: ["Translation lookaside buffer"]
summary: "프로세서가 최근 주소 변환 결과를 재사용하도록 보관하는 캐시다."
defined_in: "가상 메모리·CPU"
related: ["[[Memory Manager]]"]
status: "draft"
---

## 어떻게 쓰이나

프로세서가 최근 주소 변환 결과를 재사용하도록 보관하는 캐시다.

## 헷갈리는 점

가상 페이지의 실제 데이터를 담는 일반 데이터 캐시나 원본 페이지 테이블이 아니다.

## 확인 방법

수집 문헌 086번(「Bochspwn: Identifying 0-days via system-wide memory access pattern analysis」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-memory-manager).
