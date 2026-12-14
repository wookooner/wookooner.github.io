---
title: "ZwOpenKey"
ko: "레지스트리 키 열기"
kind: function
summary: "ZwOpenKey 루틴은 기존 레지스트리 키를 연다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Configuration Manager]]"
related: ["[[ZwCreateKey]]", "[[ZwDeleteKey]]", "[[ZwEnumerateKey]]", "[[ZwEnumerateValueKey]]", "[[ZwFlushKey]]", "[[ZwQueryKey]]", "[[ZwQueryValueKey]]", "[[ZwSetValueKey]]", "[[ZwClose]]", "[[OBJECT_ATTRIBUTES]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwopenkey"
---

## 공식 설명

> The ZwOpenKey routine opens an existing registry key.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `KeyHandle` | out | Pointer to the HANDLE variable that receives the handle to the key. |  |
| `DesiredAccess` | in | Specifies an ACCESS_MASK value that determines the requested access to the object. | [[ZwCreateKey]] |
| `ObjectAttributes` | in | Pointer to an OBJECT_ATTRIBUTES structure that specifies the object name and other attributes. | [[OBJECT_ATTRIBUTES]] |

## 반환값

ZwOpenKey returns STATUS_SUCCESS if the given key was opened.

## 출처

- Microsoft Learn: [ZwOpenKey](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwopenkey)
