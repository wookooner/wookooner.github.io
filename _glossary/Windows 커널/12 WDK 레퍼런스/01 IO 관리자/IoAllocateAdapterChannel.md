---
title: "IoAllocateAdapterChannel"
ko: "어댑터 채널 할당(사용 중단)"
kind: function
summary: "더 이상 사용되지 않으며 PALLOCATE_ADAPTER_CHANNEL을 사용해야 한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioallocateadapterchannel"
---

## 공식 설명

> Deprecated. Use PALLOCATE_ADAPTER_CHANNEL.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `AdapterObject` |  |  |  |
| `NumberOfMapRegisters` |  |  |  |
| `Context` |  |  |  |

## 반환값

This function returns NTKERNELAPI NTSTATUS.

## 출처

- Microsoft Learn: [IoAllocateAdapterChannel](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioallocateadapterchannel)
