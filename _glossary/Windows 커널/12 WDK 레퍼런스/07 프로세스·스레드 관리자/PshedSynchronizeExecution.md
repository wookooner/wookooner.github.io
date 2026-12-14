---
title: "PshedSynchronizeExecution"
ko: "오류 처리와 실행 동기화"
kind: function
summary: "PshedSynchronizeExecution 함수는 지정한 함수의 실행을 오류 원본의 하드웨어 오류 처리와 동기화한다."
defined_in: "ntddk.h · Pshed.dll"
decl: ntddk
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pshedsynchronizeexecution"
---

## 공식 설명

> The PshedSynchronizeExecution function synchronizes the execution of a given function with the hardware error processing for an error source.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= DIRQL |
| 라이브러리 | Pshed.lib · Pshed.dll |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ErrorSource` | in | A pointer to a WHEA_ERROR_SOURCE_DESCRIPTOR structure that describes an error source. |  |
| `SynchronizeRoutine` | in | A pointer to a caller-supplied function whose execution is synchronized with the hardware error processing for the error source described by the *ErrorSource* parameter. |  |
| `SynchronizeContext` | in | A pointer to a caller-supplied context area that is passed to the function pointed to by the *SynchronizeRoutine* parameter. |  |

## 반환값

PshedSynchronizeExecution returns the value that is returned by the function pointed to by the *SynchronizeRoutine* parameter.

## 출처

- Microsoft Learn: [PshedSynchronizeExecution](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pshedsynchronizeexecution)
