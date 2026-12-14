---
title: "PsGetCurrentThread"
ko: "현재 스레드 식별"
kind: function
summary: "현재 스레드를 식별한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Process Manager]]"
related: ["[[KeGetCurrentThread]]", "[[PsCreateSystemThread]]", "[[PsGetCurrentProcessId]]", "[[PsIsSystemThread]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-psgetcurrentthread"
---

## 공식 설명

> Learn how the PsGetCurrentThread routine (wdm.h) identifies the current thread.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 반환값

PsGetCurrentThread returns a pointer to the executive thread object that represents the currently executing thread.

## 출처

- Microsoft Learn: [PsGetCurrentThread](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-psgetcurrentthread)
