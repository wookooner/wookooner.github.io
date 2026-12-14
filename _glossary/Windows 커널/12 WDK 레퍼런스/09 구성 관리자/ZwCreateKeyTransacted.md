---
title: "ZwCreateKeyTransacted"
ko: "트랜잭션 레지스트리 키 생성/열기"
kind: function
summary: "ZwCreateKeyTransacted 루틴은 새 레지스트리 키를 만들거나 기존 키를 열고 해당 키를 트랜잭션과 연결한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Configuration Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwcreatekeytransacted"
---

## 공식 설명

> The ZwCreateKeyTransacted routine creates a new registry key or opens an existing one, and it associates the key with a transaction.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows Vista and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `KeyHandle` | out | A pointer to a HANDLE variable into which the routine writes the handle to the key. |  |
| `DesiredAccess` | in | Specifies the type of access to the key that the caller requests. |  |
| `ObjectAttributes` | in | A pointer to the object attributes of the key being opened. |  |
| `TitleIndex` |  |  |  |
| `Class` | in, optional | Device and intermediate drivers set this parameter to NULL. |  |
| `CreateOptions` | in | Specifies the options to apply when the routine creates or opens the key. |  |
| `TransactionHandle` | in | A handle to a transaction object. |  |
| `Disposition` | out, optional | A pointer to a location into which the routine writes one of the following values to indicate whether the call created a new key or opened an existing one. |  |

## 반환값

ZwCreateKeyTransacted returns STATUS_SUCCESS if the call successfully creates or opens the key.

## 출처

- Microsoft Learn: [ZwCreateKeyTransacted](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwcreatekeytransacted)
