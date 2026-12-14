---
title: "IO_DRIVER_CREATE_CONTEXT"
ko: "생성 컨텍스트 구조체"
kind: struct
summary: "IO_DRIVER_CREATE_CONTEXT 구조체는 IoCreateFileEx 및 FltCreateFileEx2 루틴에 추가 매개변수를 전달하는 데 사용된다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[I/O Manager]]"
related: ["[[IoCreateFileEx]]", "[[IoCreateFileSpecifyDeviceObjectHint]]", "[[IoGetTransactionParameterBlock]]", "[[IoInitializeDriverCreateContext]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_io_driver_create_context"
---

## 공식 설명

> The IO_DRIVER_CREATE_CONTEXT structure is used to pass additional parameters to the IoCreateFileEx and FltCreateFileEx2 routines.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |

## 필드

- [[IO_DRIVER_CREATE_CONTEXT.Size|Size]] — 구조체 크기
- [[IO_DRIVER_CREATE_CONTEXT.ExtraCreateParameter|ExtraCreateParameter]] — ECP 목록
- [[IO_DRIVER_CREATE_CONTEXT.DeviceObjectHint|DeviceObjectHint]] — 장치 객체 힌트
- [[IO_DRIVER_CREATE_CONTEXT.TxnParameters|TxnParameters]] — 연결할 트랜잭션
- [[IO_DRIVER_CREATE_CONTEXT.SiloContext|SiloContext]] — 파일이 있는 컨테이너

## 출처

- Microsoft Learn: [IO_DRIVER_CREATE_CONTEXT](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_io_driver_create_context)
