---
title: "ObUnRegisterCallbacks"
ko: "ObRegisterCallbacks 콜백 해제"
kind: function
summary: "ObUnRegisterCallbacks 루틴은 ObRegisterCallbacks 루틴으로 등록한 콜백 루틴 집합의 등록을 해제한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Object Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-obunregistercallbacks"
---

## 공식 설명

> The ObUnRegisterCallbacks routine unregisters a set of callback routines that were registered with the ObRegisterCallbacks routine.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows Vista with Service Pack 1 (SP1), Windows Server 2008, and later versions of the Windows operating system. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `RegistrationHandle` | in | A value that identifies the set of callback routines to unregister. |  |

## 출처

- Microsoft Learn: [ObUnRegisterCallbacks](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-obunregistercallbacks)
