---
title: "RtlGetVersion"
ko: "OS 버전 정보 반환"
kind: function
summary: "RtlGetVersion 루틴은 현재 실행 중인 운영체제의 버전 정보를 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlgetversion"
---

## 공식 설명

> The RtlGetVersion routine returns version information about the currently running operating system.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `lpVersionInformation` | out | Pointer to either a RTL_OSVERSIONINFOW structure or a RTL_OSVERSIONINFOEXW structure that contains the version information about the currently running operating system. |  |

## 반환값

RtlGetVersion returns STATUS_SUCCESS.

## 출처

- Microsoft Learn: [RtlGetVersion](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlgetversion)
