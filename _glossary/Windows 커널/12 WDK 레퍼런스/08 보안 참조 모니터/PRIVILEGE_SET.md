---
title: "PRIVILEGE_SET"
ko: "권한 집합"
kind: struct
summary: "보안 권한(privilege)의 집합을 지정하는 구조체."
defined_in: "wdm.h"
decl: wdm
module: "[[Security Reference Monitor]]"
related: ["[[SeAccessCheck]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_privilege_set"
---

## 공식 설명

> The PRIVILEGE_SET structure specifies a set of security privileges.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 필드

- [[PRIVILEGE_SET.PrivilegeCount|PrivilegeCount]] — 권한 수
- [[PRIVILEGE_SET.Control|Control]] — 권한 제어 플래그
- [[PRIVILEGE_SET.Privilege|Privilege]] — 권한 배열

## 출처

- Microsoft Learn: [PRIVILEGE_SET](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_privilege_set)
