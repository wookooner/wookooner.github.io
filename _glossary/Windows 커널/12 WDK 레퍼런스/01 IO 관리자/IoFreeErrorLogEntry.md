---
title: "IoFreeErrorLogEntry"
ko: "오류 로그 항목 해제"
kind: function
summary: "IoFreeErrorLogEntry 루틴은 사용하지 않은 오류 로그 항목을 해제한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iofreeerrorlogentry"
---

## 공식 설명

> The IoFreeErrorLogEntry routine frees an unused error log entry.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows XP and later versions of the Windows operating system. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ElEntry` | in | Pointer to an error log packet allocated by IoAllocateErrorLogEntry. |  |

## 출처

- Microsoft Learn: [IoFreeErrorLogEntry](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iofreeerrorlogentry)
