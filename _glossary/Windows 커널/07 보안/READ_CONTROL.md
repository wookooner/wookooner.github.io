---
title: "READ_CONTROL"
ko: "보안 설명자 읽기 권한"
kind: "constant"
aliases: []
summary: "객체 보안 설명자의 소유자·그룹·DACL 같은 정보를 읽는 표준 접근 권한이다."
defined_in: "Windows 접근 마스크"
related: ["[[ACCESS_MASK]]"]
status: "draft"
---

## 어떻게 쓰이나

객체 보안 설명자의 소유자·그룹·DACL 같은 정보를 읽는 표준 접근 권한이다.

## 헷갈리는 점

SACL을 읽는 권한까지 자동으로 포함하지 않는다.

## 확인 방법

수집 문헌 001번(「Windows Kernel Logic Bug Class: Access Mode Mismatch in IO Manager」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-security-reference-monitor).
