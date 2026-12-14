---
title: "KeGetCurrentThread"
ko: "현재 스레드 식별"
kind: function
summary: "현재 스레드를 식별한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kegetcurrentthread"
---

## 공식 설명

> The KeGetCurrentThread routine identifies the current thread.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 반환값

KeGetCurrentThread returns a pointer to an opaque thread object.

## 출처

- Microsoft Learn: [KeGetCurrentThread](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kegetcurrentthread)
