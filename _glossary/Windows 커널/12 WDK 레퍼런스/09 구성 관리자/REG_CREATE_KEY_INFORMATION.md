---
title: "REG_CREATE_KEY_INFORMATION"
ko: "키 생성 정보(구형)"
kind: struct
aliases: ["PREG_OPEN_KEY_INFORMATION", "REG_OPEN_KEY_INFORMATION"]
summary: "REG_CREATE_KEY_INFORMATION 구조체는 더 이상 사용되지 않으며 대신 REG_CREATE_KEY_INFORMATION_V1을 사용해야 한다. 이 구조체는 레지스트리 키가 생성될 때 드라이버의 RegistryCallback 루틴이 사용할 수 있는 정보를 담는다."
defined_in: "wdm.h"
decl: wdm
module: "[[Configuration Manager]]"
related: ["[[REG_POST_OPERATION_INFORMATION]]", "[[EX_CALLBACK_FUNCTION]]", "[[보안 설명자]]", "[[ZwCreateKey]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_reg_create_key_information"
---

## 공식 설명

> Obsolete, use REG_CREATE_KEY_INFORMATION_V1 instead. The REG_CREATE_KEY_INFORMATION structure contains information that a driver's RegistryCallback routine can use when a registry key that is being created.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 필드

- [[REG_CREATE_KEY_INFORMATION.CompleteName|CompleteName]] — 새 키 경로
- [[REG_CREATE_KEY_INFORMATION.RootObject|RootObject]] — 루트 키 객체
- [[REG_CREATE_KEY_INFORMATION.ObjectType|ObjectType]] — 객체 형식(내부용)
- [[REG_CREATE_KEY_INFORMATION.CreateOptions|CreateOptions]] — 생성 옵션
- [[REG_CREATE_KEY_INFORMATION.Class|Class]] — 키 객체 클래스
- [[REG_CREATE_KEY_INFORMATION.SecurityDescriptor|SecurityDescriptor]] — 보안 설명자
- [[REG_CREATE_KEY_INFORMATION.SecurityQualityOfService|SecurityQualityOfService]] — 보안 서비스 품질
- [[REG_CREATE_KEY_INFORMATION.DesiredAccess|DesiredAccess]] — 요청 액세스 마스크
- [[REG_CREATE_KEY_INFORMATION.GrantedAccess|GrantedAccess]] — 부여된 액세스 마스크
- [[REG_CREATE_KEY_INFORMATION.Disposition|Disposition]] — 생성 결과 처분
- [[REG_CREATE_KEY_INFORMATION.ResultObject|ResultObject]] — 결과 키 객체
- [[REG_CREATE_KEY_INFORMATION.CallContext|CallContext]] — 호출 컨텍스트
- [[REG_CREATE_KEY_INFORMATION.RootObjectContext|RootObjectContext]] — 루트 객체 컨텍스트
- [[REG_CREATE_KEY_INFORMATION.Transaction|Transaction]] — 트랜잭션 객체
- [[REG_CREATE_KEY_INFORMATION.Reserved|Reserved]] — V1 확장 표시

## 출처

- Microsoft Learn: [REG_CREATE_KEY_INFORMATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_reg_create_key_information)
