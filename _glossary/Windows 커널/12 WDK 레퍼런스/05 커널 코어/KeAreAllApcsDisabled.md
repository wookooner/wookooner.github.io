---
title: "KeAreAllApcsDisabled"
ko: "모든 APC 비활성 여부 확인"
kind: function
summary: "KeAreAllApcsDisabled 루틴은 호출 스레드가 모든 APC 전달을 비활성화하는 guarded region 안에 있거나 IRQL >= APC_LEVEL에서 실행 중인지 나타낸다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keareallapcsdisabled"
---

## 공식 설명

> The KeAreAllApcsDisabled routine indicates whether the calling thread is inside a guarded region or running at IRQL >= APC_LEVEL, which disables all APC delivery.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows Server 2003 and later versions of Windows. |

## 반환값

KeAreAllApcsDisabled returns TRUE if the calling thread is inside a guarded region or running at IRQL >= APC_LEVEL, and FALSE otherwise.

## 출처

- Microsoft Learn: [KeAreAllApcsDisabled](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keareallapcsdisabled)
