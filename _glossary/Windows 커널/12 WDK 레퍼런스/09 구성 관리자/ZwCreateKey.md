---
title: "ZwCreateKey"
ko: "레지스트리 키 생성/열기"
kind: function
summary: "ZwCreateKey 루틴은 새 레지스트리 키를 만들거나 기존 키를 연다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Configuration Manager]]"
related: ["[[ZwClose]]", "[[ZwDeleteKey]]", "[[ZwEnumerateKey]]", "[[ZwEnumerateValueKey]]", "[[ZwFlushKey]]", "[[ZwNotifyChangeKey]]", "[[ZwOpenKey]]", "[[ZwQueryValueKey]]", "[[ZwSetValueKey]]", "[[OBJECT_ATTRIBUTES]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwcreatekey"
---

## 공식 설명

> The ZwCreateKey routine creates a new registry key or opens an existing one.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `KeyHandle` | out | Pointer to a HANDLE variable that receives a handle to the key. |  |
| `DesiredAccess` | in | Specifies an ACCESS_MASK value that determines the requested access to the object. | [[ZwNotifyChangeKey]] |
| `ObjectAttributes` | in | Pointer to an OBJECT_ATTRIBUTES structure that specifies the object name and other attributes. | [[OBJECT_ATTRIBUTES]], [[OBJECT_ATTRIBUTES]] |
| `TitleIndex` |  |  |  |
| `Class` | in, optional | Pointer to a Unicode string that contains the key's object class. |  |
| `CreateOptions` | in | Specifies the options to apply when creating or opening a key, specified as a compatible combination of the following flags. \| *CreateOptions* flag \| Description \| \|---\|---\| \| REG_OPTION_VOLATILE \| Key is not preserved… |  |
| `Disposition` | out, optional | Pointer to a variable that receives a value indicating whether a new key was created or an existing one opened. \| *Disposition* value \| Description \| \|---\|---\| \| REG_CREATED_NEW_KEY \| A new key was created. \| \|… |  |

## 반환값

ZwCreateKey returns STATUS_SUCCESS on success, or the appropriate NTSTATUS error code on failure.

## 출처

- Microsoft Learn: [ZwCreateKey](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwcreatekey)
