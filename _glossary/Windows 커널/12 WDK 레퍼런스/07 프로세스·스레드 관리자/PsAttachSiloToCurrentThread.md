---
title: "PsAttachSiloToCurrentThread"
ko: "Silo를 현재 스레드에 연결"
kind: function
summary: "이 루틴은 스레드를 지정한 Silo에 일시적으로 배치한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psattachsilotocurrentthread"
---

## 공식 설명

> This routine places a thread temporarily into the specified Silo.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 최소 지원 | Windows 10, version 1607 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Silo` | in | The silo that the thread is to impersonate. |  |

## 반환값

The previous silo that was attached to the current thread.

## 출처

- Microsoft Learn: [PsAttachSiloToCurrentThread](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psattachsilotocurrentthread)
