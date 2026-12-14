---
title: "OB_POST_CREATE_HANDLE_INFORMATION"
ko: "핸들 생성 후 정보"
kind: struct
summary: "OB_POST_CREATE_HANDLE_INFORMATION 구조체는 열린 스레드 또는 프로세스 핸들에 대한 정보를 ObjectPostCallback 루틴에 제공한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Object Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_ob_post_create_handle_information"
---

## 공식 설명

> The OB_POST_CREATE_HANDLE_INFORMATION structure provides information to a ObjectPostCallback routine about a thread or process handle that has been opened.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Available in Windows Server 2008 and later versions of the Windows operating system. |

## 필드

- [[OB_POST_CREATE_HANDLE_INFORMATION.GrantedAccess|GrantedAccess]] — 부여된 액세스

## 출처

- Microsoft Learn: [OB_POST_CREATE_HANDLE_INFORMATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_ob_post_create_handle_information)
