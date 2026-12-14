---
title: "PsGetServerSiloActiveConsoleId"
ko: "서버 Silo 활성 콘솔 ID 조회"
kind: function
summary: "제공된 스레드의 현재 서버 silo 컨텍스트에 대한 활성 콘솔을 가져온다."
defined_in: "ntddk.h · NtosKrnl.exe (kernel mode)"
decl: ntddk
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetserversiloactiveconsoleid"
---

## 공식 설명

> Gets the active console for the current server silo context for the supplied thread.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe (kernel mode) |
| 최소 지원 | Windows 10, version 1709 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Silo` |  |  |  |

## 반환값

Returns the session id for the active console session.

## 출처

- Microsoft Learn: [PsGetServerSiloActiveConsoleId](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetserversiloactiveconsoleid)
