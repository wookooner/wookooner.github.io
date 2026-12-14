---
title: "ZwOpenKeyTransacted"
ko: "트랜잭션 레지스트리 키 열기"
kind: function
summary: "ZwOpenKeyTransacted 루틴은 기존 레지스트리 키를 열고 해당 키를 트랜잭션과 연결한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Configuration Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwopenkeytransacted"
---

## 공식 설명

> The ZwOpenKeyTransacted routine opens an existing registry key and associates the key with a transaction.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows Vista and later versions of the Windows operating system. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `KeyHandle` | out | A pointer to a HANDLE variable into which the routine writes the handle to the key. |  |
| `DesiredAccess` | in | Specifies the type of access to the key that the caller requests. |  |
| `ObjectAttributes` | in | A pointer to the object attributes of the key being opened. |  |
| `TransactionHandle` | in | A handle to a transaction object. |  |

## 반환값

ZwOpenKeyTransacted returns STATUS_SUCCESS if the call successfully opens the key.

## 출처

- Microsoft Learn: [ZwOpenKeyTransacted](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwopenkeytransacted)
