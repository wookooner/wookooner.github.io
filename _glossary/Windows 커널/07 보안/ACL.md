---
title: "ACL"
ko: "접근 제어 목록"
kind: "struct"
aliases: ["Access control list"]
summary: "접근 허용·거부 또는 감사 규칙을 담는 ACE의 목록이다."
defined_in: "Windows 보안 설명자"
related: ["[[Security descriptor]]"]
status: "draft"
autolink: false
decl: wdm
---

## 어떻게 쓰이나

접근 허용·거부 또는 감사 규칙을 담는 ACE의 목록이다.

## 헷갈리는 점

ACL은 목록의 형식이고 DACL과 SACL은 그 목록이 맡는 역할이다.

## 확인 방법

[Windows Kernel-Mode Security Reference Monitor - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-security-reference-monitor)에서 `ACL` 표기를 확인한다.

## 공식 레퍼런스 (Microsoft Learn)

> The ACL structure is the header of an access-control list (ACL). A complete ACL consists of an ACL structure followed by an ordered list of zero or more access-control entries (ACE).

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

### 필드

- [[ACL.AclRevision|AclRevision]] — ACL 리비전
- [[ACL.Sbz1|Sbz1]] — 패딩 바이트
- [[ACL.AclSize|AclSize]] — ACL 크기
- [[ACL.AceCount|AceCount]] — ACE 개수
- [[ACL.Sbz2|Sbz2]] — 패딩 바이트

### 출처

- Microsoft Learn: [ACL](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_acl)
