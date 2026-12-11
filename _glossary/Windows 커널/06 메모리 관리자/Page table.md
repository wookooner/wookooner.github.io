---
title: "Page table"
ko: "페이지 테이블"
kind: "concept"
aliases: ["페이지 테이블"]
summary: "가상 페이지를 물리 페이지 또는 그 상태 정보에 대응시키는 주소 변환 자료구조다."
defined_in: "Windows 메모리 관리자"
related: ["[[Memory Manager]]"]
status: "draft"
---

## 어떻게 쓰이나

가상 페이지를 물리 페이지 또는 그 상태 정보에 대응시키는 주소 변환 자료구조다.

## 헷갈리는 점

페이지 테이블 전체와 항목 한 개를 뜻하는 PTE를 구분한다.

## 확인 방법

수집 문헌 009번(「Secure Pool Internals: Dynamic KDP Behind The Hood」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-memory-manager).
