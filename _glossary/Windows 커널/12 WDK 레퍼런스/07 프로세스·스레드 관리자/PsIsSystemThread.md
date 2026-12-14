---
title: "PsIsSystemThread"
ko: "시스템 스레드 여부 확인"
kind: function
summary: "PsIsSystemThread 루틴은 주어진 스레드가 시스템 스레드인지 확인한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psissystemthread"
---

## 공식 설명

> The PsIsSystemThread routine checks whether a given thread is a system thread.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Thread` | in | Pointer to the thread to be checked. |  |

## 반환값

PsIsSystemThread returns TRUE if the specified thread is a system thread, FALSE otherwise.

## 출처

- Microsoft Learn: [PsIsSystemThread](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psissystemthread)
