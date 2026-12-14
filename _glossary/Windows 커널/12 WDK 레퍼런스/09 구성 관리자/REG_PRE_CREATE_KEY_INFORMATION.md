---
title: "REG_PRE_CREATE_KEY_INFORMATION"
ko: "키 생성/열기 전 정보"
kind: struct
aliases: ["PREG_PRE_OPEN_KEY_INFORMATION", "REG_PRE_OPEN_KEY_INFORMATION"]
summary: "REG_PRE_OPEN_KEY_INFORMATION 구조체는 곧 열릴 레지스트리 키의 이름을 담는다."
defined_in: "wdm.h"
decl: wdm
module: "[[Configuration Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_reg_pre_create_key_information"
---

## 공식 설명

> The REG_PRE_OPEN_KEY_INFORMATION structure contains the name of a registry key that is about to be opened.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Available only on Microsoft Windows XP. |

## 필드

- [[REG_PRE_CREATE_KEY_INFORMATION.CompleteName|CompleteName]] — 키 전체 경로

## 출처

- Microsoft Learn: [REG_PRE_CREATE_KEY_INFORMATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_reg_pre_create_key_information)
