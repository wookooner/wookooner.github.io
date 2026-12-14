---
title: "PshedUnregisterPlugin"
ko: "PSHED 플러그인 등록 해제"
kind: function
summary: "Microsoft는 PshedUnregisterPlugin 함수를 내부 용도로만 예약해 두었으며, 코드에서 이 함수를 사용하지 말아야 한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pshedunregisterplugin"
---

## 공식 설명

> Microsoft reserves the PshedUnregisterPlugin function for internal use only. Don't use this function in your code.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `PluginHandle` |  |  |  |

## 반환값

This function returns NTPSHEDAPI VOID.

## 출처

- Microsoft Learn: [PshedUnregisterPlugin](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pshedunregisterplugin)
