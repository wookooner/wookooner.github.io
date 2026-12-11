---
title: "Working set"
ko: "작업 집합"
kind: "concept"
aliases: []
summary: "특정 프로세스 등의 가상 메모리에서 현재 물리 메모리에 상주하는 페이지 집합이다."
defined_in: "Windows 메모리 관리자"
related: ["[[Memory Manager]]"]
status: "draft"
---

## 어떻게 쓰이나

특정 프로세스 등의 가상 메모리에서 현재 물리 메모리에 상주하는 페이지 집합이다.

## 헷갈리는 점

예약한 전체 가상 주소 범위나 커밋 크기와 같지 않다.

## 확인 방법

수집 문헌 031번(「Understanding a New Mitigation: Module Tampering Protection」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-memory-manager).
