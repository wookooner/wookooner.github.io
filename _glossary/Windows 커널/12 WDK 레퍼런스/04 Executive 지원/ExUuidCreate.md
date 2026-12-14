---
title: "ExUuidCreate"
ko: "UUID 생성"
kind: function
summary: "ExUuidCreate 루틴은 UUID(GUID) 구조체를 새로 생성된 값으로 초기화한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-exuuidcreate"
---

## 공식 설명

> The ExUuidCreate routine initializes a UUID (GUID) structure to a newly generated value.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Uuid` | out | A pointer to a caller-allocated UUID (GUID) structure that is set to a new UUID value. |  |

## 반환값

Possible return values include the following status codes. | return code | description | |--|--| | status_success | the routine successfully generated a uuid that is universally unique. | | rpc_nt_uuid_local_only | the routine generated a uuid that is unique only to this computer. this can occur…

## 출처

- Microsoft Learn: [ExUuidCreate](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-exuuidcreate)
