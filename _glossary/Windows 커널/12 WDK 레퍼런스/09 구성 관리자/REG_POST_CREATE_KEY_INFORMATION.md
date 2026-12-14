---
title: "REG_POST_CREATE_KEY_INFORMATION"
ko: "키 생성 후 정보"
kind: struct
aliases: ["PREG_POST_OPEN_KEY_INFORMATION", "REG_POST_OPEN_KEY_INFORMATION"]
summary: "REG_POST_CREATE_KEY_INFORMATION 구조체는 레지스트리 키 생성 시도의 결과를 담는다."
defined_in: "wdm.h"
decl: wdm
module: "[[Configuration Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_reg_post_create_key_information"
---

## 공식 설명

> The REG_POST_CREATE_KEY_INFORMATION structure contains the result of an attempt to create a registry key.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Available only on Microsoft Windows XP. |

## 필드

- [[REG_POST_CREATE_KEY_INFORMATION.CompleteName|CompleteName]] — 키 전체 경로
- [[REG_POST_CREATE_KEY_INFORMATION.Object|Object]] — 생성된 키 객체
- [[REG_POST_CREATE_KEY_INFORMATION.Status|Status]] — 작업 상태

## 출처

- Microsoft Learn: [REG_POST_CREATE_KEY_INFORMATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_reg_post_create_key_information)
