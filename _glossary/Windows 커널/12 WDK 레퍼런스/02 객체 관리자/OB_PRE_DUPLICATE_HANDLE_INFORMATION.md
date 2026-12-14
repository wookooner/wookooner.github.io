---
title: "OB_PRE_DUPLICATE_HANDLE_INFORMATION"
ko: "핸들 복제 전 정보"
kind: struct
summary: "OB_PRE_DUPLICATE_HANDLE_INFORMATION 구조체는 복제되고 있는 스레드 또는 프로세스 핸들에 대한 정보를 ObjectPreCallback 루틴에 제공한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Object Manager]]"
related: ["[[POB_PRE_OPERATION_CALLBACK]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_ob_pre_duplicate_handle_information"
---

## 공식 설명

> The OB_PRE_DUPLICATE_HANDLE_INFORMATION structure provides information to an ObjectPreCallback routine about a thread or process handle that is being duplicated.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Available in Windows Server 2008 and later versions of the Windows operating system. |

## 필드

- [[OB_PRE_DUPLICATE_HANDLE_INFORMATION.DesiredAccess|DesiredAccess]] — 부여할 액세스 권한
- [[OB_PRE_DUPLICATE_HANDLE_INFORMATION.OriginalDesiredAccess|OriginalDesiredAccess]] — 원래 요청된 액세스
- [[OB_PRE_DUPLICATE_HANDLE_INFORMATION.SourceProcess|SourceProcess]] — 핸들 원본 프로세스
- [[OB_PRE_DUPLICATE_HANDLE_INFORMATION.TargetProcess|TargetProcess]] — 핸들 대상 프로세스

## 출처

- Microsoft Learn: [OB_PRE_DUPLICATE_HANDLE_INFORMATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_ob_pre_duplicate_handle_information)
