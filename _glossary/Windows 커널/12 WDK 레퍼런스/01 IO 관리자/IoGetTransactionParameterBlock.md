---
title: "IoGetTransactionParameterBlock"
ko: "트랜잭션 매개변수 블록 조회"
kind: function
summary: "IoGetTransactionParameterBlock 루틴은 트랜잭션 파일 작업의 트랜잭션 매개변수 블록을 반환한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iogettransactionparameterblock"
---

## 공식 설명

> The IoGetTransactionParameterBlock routine returns the transaction parameter block for a transacted file operation.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows Vista and later |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileObject` | in | A pointer to a file object for the file. |  |

## 반환값

The IoGetTransactionParameterBlock routine returns a pointer to the TXN_PARAMETER_BLOCK structure if the file operation is transacted, otherwise it returns NULL.

## 출처

- Microsoft Learn: [IoGetTransactionParameterBlock](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iogettransactionparameterblock)
