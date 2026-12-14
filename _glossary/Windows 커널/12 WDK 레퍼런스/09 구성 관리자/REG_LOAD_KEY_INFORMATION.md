---
title: "REG_LOAD_KEY_INFORMATION"
ko: "하이브 로드 정보"
kind: struct
summary: "REG_LOAD_KEY_INFORMATION 구조체는 로드되고 있는 레지스트리 하이브에 대한 정보를 담는다."
defined_in: "wdm.h"
decl: wdm
module: "[[Configuration Manager]]"
related: ["[[CmSetCallbackObjectContext]]", "[[EX_CALLBACK_FUNCTION]]", "[[ZwCreateKey]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_reg_load_key_information"
---

## 공식 설명

> The REG_LOAD_KEY_INFORMATION structure contains information about a registry hive that is being loaded.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 필드

- [[REG_LOAD_KEY_INFORMATION.Object|Object]] — 루트 키 객체
- [[REG_LOAD_KEY_INFORMATION.KeyName|KeyName]] — 루트 키 이름
- [[REG_LOAD_KEY_INFORMATION.SourceFile|SourceFile]] — 하이브 원본 파일
- [[REG_LOAD_KEY_INFORMATION.Flags|Flags]] — 시스템 예약
- [[REG_LOAD_KEY_INFORMATION.TrustClassObject|TrustClassObject]] — 신뢰 클래스 객체(예약)
- [[REG_LOAD_KEY_INFORMATION.UserEvent|UserEvent]] — 언로드 이벤트
- [[REG_LOAD_KEY_INFORMATION.DesiredAccess|DesiredAccess]] — 요청 액세스 마스크
- [[REG_LOAD_KEY_INFORMATION.RootHandle|RootHandle]] — 루트 핸들
- [[REG_LOAD_KEY_INFORMATION.CallContext|CallContext]] — 호출 컨텍스트
- [[REG_LOAD_KEY_INFORMATION.ObjectContext|ObjectContext]] — 객체 컨텍스트
- [[REG_LOAD_KEY_INFORMATION.Reserved|Reserved]] — 시스템 예약

## 출처

- Microsoft Learn: [REG_LOAD_KEY_INFORMATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_reg_load_key_information)
