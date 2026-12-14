---
title: "PsDetachSiloFromCurrentThread"
ko: "Silo를 현재 스레드에서 분리"
kind: function
summary: "이 루틴은 연결(attach)로 추가된 silo에서 스레드를 제거한다. 연결에 대한 자세한 내용은 PsAttachSiloToCurrentThread 루틴을 참조한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Process Manager]]"
related: ["[[PsAttachSiloToCurrentThread]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psdetachsilofromcurrentthread"
---

## 공식 설명

> This routine removes a thread from a silo which was added by an attach. For more info about attaching, see the PsAttachSiloToCurrentThread routine.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 최소 지원 | Windows 10, version 1607 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `PreviousSilo` | in | The value returned from the silo attach call. |  |

## 출처

- Microsoft Learn: [PsDetachSiloFromCurrentThread](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psdetachsilofromcurrentthread)
