---
title: "OB_PRE_CREATE_HANDLE_INFORMATION"
ko: "핸들 생성 전 정보"
kind: struct
summary: "OB_PRE_CREATE_HANDLE_INFORMATION 구조체는 열리고 있는 스레드 또는 프로세스 핸들에 대한 정보를 ObjectPreCallback 루틴에 제공한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Object Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_ob_pre_create_handle_information"
---

## 공식 설명

> The OB_PRE_CREATE_HANDLE_INFORMATION structure provides information to an ObjectPreCallback routine about a thread or process handle that is being opened.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Available in Windows Server 2008 and later versions of the Windows operating system. |

## 필드

- [[OB_PRE_CREATE_HANDLE_INFORMATION.DesiredAccess|DesiredAccess]] — 부여할 액세스 권한
- [[OB_PRE_CREATE_HANDLE_INFORMATION.OriginalDesiredAccess|OriginalDesiredAccess]] — 원래 요청된 액세스

## 출처

- Microsoft Learn: [OB_PRE_CREATE_HANDLE_INFORMATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_ob_pre_create_handle_information)
