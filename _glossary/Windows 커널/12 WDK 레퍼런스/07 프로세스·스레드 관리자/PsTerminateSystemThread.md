---
title: "PsTerminateSystemThread"
ko: "시스템 스레드 종료"
kind: function
summary: "PsTerminateSystemThread 루틴은 현재 시스템 스레드를 종료한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-psterminatesystemthread"
---

## 공식 설명

> The PsTerminateSystemThread routine terminates the current system thread.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ExitStatus` | in | Specifies the status of the terminating system thread. |  |

## 반환값

PsTerminateSystemThread does not return if it successfully terminates the calling thread.

## 출처

- Microsoft Learn: [PsTerminateSystemThread](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-psterminatesystemthread)
