---
title: "ACE"
ko: "접근 제어 항목"
kind: concept
aliases: ["Access control entry"]
summary: "ACL 안에서 보안 주체와 권한 또는 감사 조건 등을 나타내는 개별 항목이다."
defined_in: "winnt.h · 공통 머리글 ACE_HEADER + 형식별 구조체 (ACCESS_ALLOWED_ACE 등)"
related: ["[[Security descriptor]]"]
status: "draft"
autolink: false
---

## 어떻게 쓰이나

ACL 안에서 보안 주체와 권한 또는 감사 조건 등을 나타내는 개별 항목이다.

## 헷갈리는 점

ACE 한 개와 ACE를 순서 있게 보관하는 ACL을 구별한다.

## 확인 방법

수집 문헌 020번(「Fooling the Sandbox: A Chrome-atic Escape」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-security-reference-monitor).
