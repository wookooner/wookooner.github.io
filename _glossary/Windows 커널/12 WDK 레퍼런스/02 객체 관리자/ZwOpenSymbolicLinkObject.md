---
title: "ZwOpenSymbolicLinkObject"
ko: "심볼릭 링크 열기"
kind: function
summary: "ZwOpenSymbolicLinkObject 루틴은 기존 심볼릭 링크를 연다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Object Manager]]"
related: ["[[ZwQuerySymbolicLinkObject]]", "[[ZwClose]]", "[[OBJECT_ATTRIBUTES]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwopensymboliclinkobject"
---

## 공식 설명

> The ZwOpenSymbolicLinkObject routine opens an existing symbolic link.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `LinkHandle` | out | Pointer to a HANDLE variable that receives a handle to the symbolic link object. |  |
| `DesiredAccess` | in | Specifies an ACCESS_MASK value that determines the requested access to the object. | [[ZwQuerySymbolicLinkObject]] |
| `ObjectAttributes` | in | Pointer to an OBJECT_ATTRIBUTES structure that specifies the object name and other attributes. | [[OBJECT_ATTRIBUTES]], [[OBJECT_ATTRIBUTES]] |

## 반환값

ZwOpenSymbolicLinkObject returns STATUS_SUCCESS on success or the appropriate error status.

## 출처

- Microsoft Learn: [ZwOpenSymbolicLinkObject](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwopensymboliclinkobject)
