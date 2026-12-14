---
title: "IoGetCurrentProcess"
ko: "현재 프로세스 포인터 반환"
kind: function
summary: "현재 프로세스에 대한 포인터를 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[PsGetCurrentProcessId]]", "[[PsGetCurrentThread]]", "[[PsGetProcessId]]", "[[PsGetCurrentProcess]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetcurrentprocess"
---

## 공식 설명

> The IoGetCurrentProcess routine returns a pointer to the current process.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

## 반환값

IoGetCurrentProcess returns a pointer to the current process.

## 출처

- Microsoft Learn: [IoGetCurrentProcess](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetcurrentprocess)
