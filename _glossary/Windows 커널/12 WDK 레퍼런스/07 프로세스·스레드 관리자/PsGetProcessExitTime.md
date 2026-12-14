---
title: "PsGetProcessExitTime"
ko: "프로세스 종료 시간 반환"
kind: function
summary: "PsGetProcessExitTime 루틴은 현재 프로세스의 종료 시간을 반환한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psgetprocessexittime"
---

## 공식 설명

> The PsGetProcessExitTime routine returns the exit time for the current process.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 반환값

PsGetProcessExitTime returns the exit time for the current process, in system time format.

## 출처

- Microsoft Learn: [PsGetProcessExitTime](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psgetprocessexittime)
