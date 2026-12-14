---
title: "ObRegisterCallbacks"
ko: "객체 핸들 콜백 등록"
kind: function
summary: "스레드·프로세스·데스크톱 핸들 작업에 대한 콜백 루틴 목록을 등록한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Object Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-obregistercallbacks"
---

## 공식 설명

> The ObRegisterCallbacks routine registers a list of callback routines for thread, process, and desktop handle operations.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows Vista with Service Pack 1 (SP1) and Windows Server 2008. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `CallbackRegistration` | in | A pointer to an OB_CALLBACK_REGISTRATION structure that specifies the list of callback routines and other registration information. |  |
| `RegistrationHandle` | out | A pointer to a variable that receives a value that identifies the set of registered callback routines. |  |

## 반환값

ObRegisterCallbacks returns an NTSTATUS value.

## 출처

- Microsoft Learn: [ObRegisterCallbacks](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-obregistercallbacks)
