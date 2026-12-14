---
title: "KE_PROCESSOR_CHANGE_NOTIFY_CONTEXT"
ko: "프로세서 변경 알림 컨텍스트"
kind: struct
summary: "KE_PROCESSOR_CHANGE_NOTIFY_CONTEXT 구조체는 하드웨어 파티션에 새 프로세서가 동적으로 추가될 때 등록된 콜백 함수에 전달되는 알림 컨텍스트를 설명한다."
defined_in: "wdm.h"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_ke_processor_change_notify_context"
---

## 공식 설명

> The KE_PROCESSOR_CHANGE_NOTIFY_CONTEXT structure describes the notification context that is passed to a registered callback function when a new processor is dynamically added to a hardware partition.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Supported starting with Windows Server 2008. |

## 필드

- [[KE_PROCESSOR_CHANGE_NOTIFY_CONTEXT.State|State]] — 프로세서 추가 상태
- [[KE_PROCESSOR_CHANGE_NOTIFY_CONTEXT.NtNumber|NtNumber]] — 새 프로세서 인덱스
- [[KE_PROCESSOR_CHANGE_NOTIFY_CONTEXT.Status|Status]] — 프로세서 추가 실패 상태
- [[KE_PROCESSOR_CHANGE_NOTIFY_CONTEXT.ProcNumber|ProcNumber]] — 새 프로세서 번호

## 출처

- Microsoft Learn: [KE_PROCESSOR_CHANGE_NOTIFY_CONTEXT](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_ke_processor_change_notify_context)
