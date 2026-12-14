---
title: "NtEnumerateTransactionObject"
ko: "KTM 객체 열거"
kind: function
summary: "ZwEnumerateTransactionObject 루틴은 컴퓨터의 KTM 객체를 열거한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Object Manager]]"
related: ["[[ZwEnumerateTransactionObject]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ntenumeratetransactionobject"
---

## 공식 설명

> The ZwEnumerateTransactionObject routine enumerates the KTM objects on a computer.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `RootObjectHandle` | in, optional | A handle to a KTM object. |  |
| `QueryType` | in | A KTMOBJECT_TYPE-typed value that identifies the object type to enumerate. |  |
| `ObjectCursor` | in, out | A pointer to a caller-allocated buffer that begins with a KTMOBJECT_CURSOR structure. | [[ZwEnumerateTransactionObject]] |
| `ObjectCursorLength` | in | The length, in bytes, of the buffer that *ObjectCursor* points to. |  |
| `ReturnLength` | out | A pointer to a caller-allocated location that receives the number of bytes that ZwEnumerateTransactionObject returns in the *ObjectCursor* buffer, including the length of the KTMOBJECT_CURSOR structure and the length… | [[ZwEnumerateTransactionObject]] |

## 반환값

ZwEnumerateTransactionObject returns STATUS_SUCCESS if the operation succeeds but the routine has not enumerated all the objects.

## 출처

- Microsoft Learn: [NtEnumerateTransactionObject](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ntenumeratetransactionobject)
