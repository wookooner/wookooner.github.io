---
title: "IoRaiseInformationalHardError"
ko: "정보성 하드 오류 표시"
kind: function
summary: "IoRaiseInformationalHardError 루틴은 사용자 I/O 요청이 실패한 이유를 나타내는 장치 I/O 오류에 대해 경고하는 대화 상자를 사용자에게 보낸다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioraiseinformationalharderror"
---

## 공식 설명

> The IoRaiseInformationalHardError routine sends a dialog box to the user, warning about a device I/O error that indicates why a user I/O request failed.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ErrorStatus` | in | The error status code (IO_ERR_XXX). |  |
| `String` | in, optional | A pointer to a Unicode string, which provides additional information about the error. |  |
| `Thread` | in, optional | A pointer to the thread whose IRP was failed due to the error specified by the ErrorStatus parameter. |  |

## 반환값

IoRaiseInformationalHardError returns TRUE if the dialog box was successfully queued.

## 출처

- Microsoft Learn: [IoRaiseInformationalHardError](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioraiseinformationalharderror)
