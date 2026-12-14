---
title: "REG_SAVE_MERGED_KEY_INFORMATION"
ko: "병합 키 저장 정보"
kind: struct
summary: "REG_SAVE_MERGED_KEY_INFORMATION 구조체를 정의한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Configuration Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-reg_save_merged_key_information"
---

## 공식 설명

> Defines the REG_SAVE_MERGED_KEY_INFORMATION structure.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 필드

- [[REG_SAVE_MERGED_KEY_INFORMATION.Object|Object]] — 객체(NULL 설정)
- [[REG_SAVE_MERGED_KEY_INFORMATION.FileHandle|FileHandle]] — 대상 파일 핸들
- [[REG_SAVE_MERGED_KEY_INFORMATION.HighKeyObject|HighKeyObject]] — 우선순위 높은 트리 루트
- [[REG_SAVE_MERGED_KEY_INFORMATION.LowKeyObject|LowKeyObject]] — 차순위 트리 루트
- [[REG_SAVE_MERGED_KEY_INFORMATION.CallContext|CallContext]] — 호출 컨텍스트
- [[REG_SAVE_MERGED_KEY_INFORMATION.ObjectContext|ObjectContext]] — 객체 컨텍스트
- [[REG_SAVE_MERGED_KEY_INFORMATION.Reserved|Reserved]] — 예약 멤버

## 출처

- Microsoft Learn: [REG_SAVE_MERGED_KEY_INFORMATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-reg_save_merged_key_information)
